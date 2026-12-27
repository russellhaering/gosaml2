package saml2

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/russellhaering/gosaml2/types"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/require"
)

// encryptionFixture encrypts assertions to a service provider which trusts no
// identity providers, so that nothing it is sent can ever be authenticated.
type encryptionFixture struct {
	sp      *SAMLServiceProvider
	pub     *rsa.PublicKey
	key     []byte
	wrapped []byte
}

func newEncryptionFixture(t *testing.T) *encryptionFixture {
	t.Helper()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "gosaml2 test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	require.NoError(t, err)

	f := &encryptionFixture{
		sp: &SAMLServiceProvider{
			IDPCertificateStore: &dsig.MemoryX509CertificateStore{},
			SPKeyStore:          dsig.TLSCertKeyStore{Certificate: [][]byte{der}, PrivateKey: priv},
		},
		pub: &priv.PublicKey,
		key: make([]byte, 16),
	}
	f.wrapped = f.wrap(t, f.key)
	return f
}

func (f *encryptionFixture) wrap(t *testing.T, key []byte) []byte {
	t.Helper()
	wrapped, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, f.pub, key, nil)
	require.NoError(t, err)
	return wrapped
}

func (f *encryptionFixture) gcm(t *testing.T, plaintext []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(f.key)
	require.NoError(t, err)
	aead, err := cipher.NewGCM(block)
	require.NoError(t, err)
	nonce := make([]byte, aead.NonceSize())
	return aead.Seal(nonce, nonce, plaintext, nil)
}

func (f *encryptionFixture) cbc(t *testing.T, padded []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(f.key)
	require.NoError(t, err)
	out := make([]byte, aes.BlockSize+len(padded))
	cipher.NewCBCEncrypter(block, out[:aes.BlockSize]).CryptBlocks(out[aes.BlockSize:], padded)
	return out
}

func encryptedAssertionXML(keyAlgorithm string, wrapped []byte, algorithm string, data []byte) string {
	b64 := base64.StdEncoding.EncodeToString
	return `<saml:EncryptedAssertion><xenc:EncryptedData>` +
		`<xenc:EncryptionMethod Algorithm="` + algorithm + `"/>` +
		`<ds:KeyInfo><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="` + keyAlgorithm + `"/>` +
		`<xenc:CipherData><xenc:CipherValue>` + b64(wrapped) + `</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>` +
		`<xenc:CipherData><xenc:CipherValue>` + b64(data) + `</xenc:CipherValue></xenc:CipherData>` +
		`</xenc:EncryptedData></saml:EncryptedAssertion>`
}

func (f *encryptionFixture) validate(assertions ...string) error {
	response := `<samlp:Response xmlns:samlp="` + SAMLProtocolNamespace + `" xmlns:saml="` + SAMLAssertionNamespace + `"` +
		` xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="r" Version="2.0">` +
		strings.Join(assertions, "") + `</samlp:Response>`
	_, err := f.sp.ValidateEncodedResponse(base64.StdEncoding.EncodeToString([]byte(response)))
	return err
}

func TestDecryptionFailuresAreIndistinguishable(t *testing.T) {
	f := newEncryptionFixture(t)
	f.sp.AllowCBCInUnsignedResponses = true

	block := func(last byte) []byte { return append(bytes.Repeat([]byte("A"), 15), last) }
	badKey := append([]byte(nil), f.wrapped...)
	badKey[10] ^= 1
	badTag := f.gcm(t, []byte("<a/>"))
	badTag[len(badTag)-1] ^= 1

	for name, assertion := range map[string]string{
		"wrapped key corrupted": encryptedAssertionXML(types.MethodRSAOAEP, badKey, types.MethodAES128CBC, f.cbc(t, block(1))),
		"wrapped key length":    encryptedAssertionXML(types.MethodRSAOAEP, f.wrap(t, make([]byte, 20)), types.MethodAES128CBC, f.cbc(t, block(1))),
		"CBC bad padding":       encryptedAssertionXML(types.MethodRSAOAEP, f.wrapped, types.MethodAES128CBC, f.cbc(t, block(0x55))),
		"CBC all zero":          encryptedAssertionXML(types.MethodRSAOAEP, f.wrapped, types.MethodAES128CBC, f.cbc(t, make([]byte, 16))),
		"CBC good padding":      encryptedAssertionXML(types.MethodRSAOAEP, f.wrapped, types.MethodAES128CBC, f.cbc(t, block(1))),
		"GCM bad tag":           encryptedAssertionXML(types.MethodRSAOAEP, f.wrapped, types.MethodAES128GCM, badTag),
		"GCM not XML":           encryptedAssertionXML(types.MethodRSAOAEP, f.wrapped, types.MethodAES128GCM, f.gcm(t, []byte("AAAA"))),
	} {
		t.Run(name, func(t *testing.T) {
			err := f.validate(assertion)
			require.ErrorIs(t, err, types.ErrDecryptionFailed)
			require.EqualError(t, err, "unable to decrypt encrypted assertion: decryption failed")
		})
	}
}

func TestRSAv15KeyTransportIsRejected(t *testing.T) {
	f := newEncryptionFixture(t)

	valid, err := rsa.EncryptPKCS1v15(rand.Reader, f.pub, f.key)
	require.NoError(t, err)

	data := f.gcm(t, []byte("<a/>"))
	validErr := f.validate(encryptedAssertionXML(types.MethodRSAv1_5, valid, types.MethodAES128GCM, data))
	invalidErr := f.validate(encryptedAssertionXML(types.MethodRSAv1_5, f.wrapped, types.MethodAES128GCM, data))

	require.ErrorContains(t, validErr, "PKCS#1 v1.5 key transport")
	require.EqualError(t, invalidErr, validErr.Error())
}

func TestCBCInUnsignedResponseIsRejectedByDefault(t *testing.T) {
	f := newEncryptionFixture(t)
	plaintext := append([]byte("<a/>"), bytes.Repeat([]byte{12}, 12)...)

	for _, alg := range []string{types.MethodAES128CBC, types.MethodAES256CBC, types.MethodTripleDESCBC} {
		err := f.validate(encryptedAssertionXML(types.MethodRSAOAEP, f.wrapped, alg, f.cbc(t, plaintext)))
		require.ErrorContains(t, err, "AllowCBCInUnsignedResponses")
	}

	// GCM is authenticated, so it is still decrypted. This fails later, because
	// the Response doesn't contain a signed assertion.
	err := f.validate(encryptedAssertionXML(types.MethodRSAOAEP, f.wrapped, types.MethodAES128GCM, f.gcm(t, []byte("<a/>"))))
	require.NotErrorIs(t, err, types.ErrDecryptionFailed)
	require.NotContains(t, fmt.Sprint(err), "decrypt")
}

func TestLimitsAreSharedBetweenAssertions(t *testing.T) {
	f := newEncryptionFixture(t)
	encrypt := func(plaintext []byte) string {
		return encryptedAssertionXML(types.MethodRSAOAEP, f.wrapped, types.MethodAES128GCM, f.gcm(t, plaintext))
	}

	// About 60% of the default limit each
	tokens := encrypt([]byte(`<a>` + strings.Repeat(`<b/>`, 10000) + `</a>`))
	require.NotErrorIs(t, f.validate(tokens), types.ErrDecryptionFailed)
	require.ErrorIs(t, f.validate(tokens, tokens), types.ErrDecryptionFailed)

	size := encrypt(deflateBytes(t, []byte(`<a>`+strings.Repeat(`b`, 3*1024*1024)+`</a>`)))
	require.NotErrorIs(t, f.validate(size), types.ErrDecryptionFailed)
	require.ErrorIs(t, f.validate(size, size), types.ErrDecryptionFailed)

	// Only decompression can amplify, so documents which aren't compressed
	// don't count towards MaximumDecompressedBodySize.
	uncompressed := encrypt([]byte(`<a>` + strings.Repeat(`b`, 3*1024*1024) + `</a>`))
	require.NotErrorIs(t, f.validate(uncompressed, size), types.ErrDecryptionFailed)
	require.ErrorIs(t, f.validate(uncompressed, size, size), types.ErrDecryptionFailed)
}

// Problems with the unencrypted parts of an EncryptedAssertion are described in
// detail, so they must be reported whether or not the key can be decrypted.
func TestMalformedCiphertextDoesNotRevealKeyValidity(t *testing.T) {
	f := newEncryptionFixture(t)
	f.sp.AllowCBCInUnsignedResponses = true

	badKey := append([]byte(nil), f.wrapped...)
	badKey[10] ^= 1

	for name, tt := range map[string]struct {
		alg  string
		data []byte
		err  string
	}{
		"GCM short":         {types.MethodAES128GCM, make([]byte, 1), "smaller than the AES-GCM nonce size"},
		"CBC partial block": {types.MethodAES128CBC, make([]byte, 17), "not a multiple"},
		"CBC empty":         {types.MethodAES128CBC, nil, "smaller than the expected CBC block size"},
		"unknown algorithm": {"urn:unknown", make([]byte, 32), "unknown symmetric encryption method"},
	} {
		t.Run(name, func(t *testing.T) {
			validErr := f.validate(encryptedAssertionXML(types.MethodRSAOAEP, f.wrapped, tt.alg, tt.data))
			invalidErr := f.validate(encryptedAssertionXML(types.MethodRSAOAEP, badKey, tt.alg, tt.data))
			require.ErrorContains(t, validErr, tt.err)
			require.EqualError(t, invalidErr, validErr.Error())
		})
	}
}

func TestAttributeLimit(t *testing.T) {
	element := func(n int) string {
		var b strings.Builder
		b.WriteString("<b")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, ` p%d:x="1"`, i)
		}
		return b.String() + "/>"
	}

	_, _, err := parseResponse([]byte(`<a>`+element(256)+`</a>`), 0, 0)
	require.NoError(t, err)

	_, _, err = parseResponse([]byte(`<a>`+element(257)+`</a>`), 0, 0)
	require.ErrorContains(t, err, "too many attributes")

	// Elements outside of the root are round-trip validated too
	_, _, err = parseResponse([]byte(element(257)+`<a/>`), 0, 0)
	require.ErrorContains(t, err, "too many attributes")

	// This would take minutes if it were round-trip validated
	_, _, err = parseResponse([]byte(element(200000)), 0, 0)
	require.ErrorContains(t, err, "too many attributes")

	// The cost is quadratic for each element, so many elements which are each
	// within the limit are bounded as well.
	_, _, err = parseResponse([]byte(`<a>`+strings.Repeat(element(200), 20)+`</a>`), 0, 0)
	require.NoError(t, err)

	_, _, err = parseResponse([]byte(`<a>`+strings.Repeat(element(200), 30)+`</a>`), 0, 0)
	require.ErrorContains(t, err, "too many attributes")

	// As large a document as the default limits allow, with more attributes on
	// each element than a SAML document has.
	_, _, err = parseResponse([]byte(`<a>`+strings.Repeat(`<b c="" d="" e="" f="" g="" h="" i=""/>`, 16000)+`</a>`), 0, 0)
	require.NoError(t, err)

	// The allowance grows with MaximumXMLTokens
	_, _, err = parseResponse([]byte(`<a>`+strings.Repeat(element(200), 30)+`</a>`), 0, 100000)
	require.NoError(t, err)
}

// A CBC encrypted assertion may only be decrypted once the Response containing
// it has been authenticated. Removing the signature from a Response must not
// get its assertion decrypted.
func TestCBCRequiresSignedResponse(t *testing.T) {
	f := newEncryptionFixture(t)
	idp := dsig.RandomKeyStoreForTest()
	_, der, err := idp.GetKeyPair()
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	f.sp.IDPCertificateStore = &dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}}

	plaintext := append([]byte("<a/>"), bytes.Repeat([]byte{12}, 12)...)
	response := `<samlp:Response xmlns:samlp="` + SAMLProtocolNamespace + `" xmlns:saml="` + SAMLAssertionNamespace + `"` +
		` xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="r" Version="2.0">` +
		encryptedAssertionXML(types.MethodRSAOAEP, f.wrapped, types.MethodAES128CBC, f.cbc(t, plaintext)) + `</samlp:Response>`

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(response))
	signed, err := dsig.NewDefaultSigningContext(idp).SignEnveloped(doc.Root())
	require.NoError(t, err)

	serialize := func(el *etree.Element) string {
		out := etree.NewDocument()
		out.SetRoot(el.Copy())
		str, err := out.WriteToString()
		require.NoError(t, err)
		return str
	}
	signedXML := serialize(signed)

	// validate applies a change to the signed Response before validating it.
	validate := func(xml string, change func(root *etree.Element)) error {
		changed := etree.NewDocument()
		require.NoError(t, changed.ReadFromString(xml))
		change(changed.Root())
		_, err := f.sp.ValidateEncodedResponse(base64.StdEncoding.EncodeToString([]byte(serialize(changed.Root()))))
		return err
	}

	// Signed: the assertion is decrypted, and turns out not to be an Assertion.
	err = validate(signedXML, func(*etree.Element) {})
	require.ErrorIs(t, err, ErrMissingAssertion)

	// Signature removed
	err = validate(signedXML, func(root *etree.Element) {
		signature := root.FindElement("./Signature")
		require.NotNil(t, signature)
		require.NotNil(t, root.RemoveChild(signature))
		require.Len(t, root.ChildElements(), 1)
	})
	require.ErrorContains(t, err, "refusing to decrypt")

	// Signature invalidated
	err = validate(signedXML, func(root *etree.Element) { root.CreateAttr("Destination", "https://example.com") })
	require.EqualError(t, err, "Signature could not be verified")

	// Signed by a key which isn't trusted
	other, err := dsig.NewDefaultSigningContext(dsig.RandomKeyStoreForTest()).SignEnveloped(doc.Root())
	require.NoError(t, err)
	err = validate(serialize(other), func(*etree.Element) {})
	require.EqualError(t, err, "Could not verify certificate against trusted certs")
}
