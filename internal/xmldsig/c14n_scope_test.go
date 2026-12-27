package xmldsig

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	"github.com/russellhaering/gosaml2/v2/internal/testutil/require"
	"github.com/russellhaering/gosaml2/v2/internal/xmltree"
)

func canonicalChild(t *testing.T, c Canonicalizer, doc string) string {
	t.Helper()
	parsed, err := xmltree.Parse([]byte(doc))
	require.NoError(t, err)
	got, err := c.Canonicalize(parsed.Root().ChildElements()[0])
	require.NoError(t, err)
	return string(got)
}

// TestC14N10SubsetKeepsOwnAttributes covers canonicalizing part of a document:
// attributes are inherited from ancestors, but the element's own win.
func TestC14N10SubsetKeepsOwnAttributes(t *testing.T) {
	require.Equal(t,
		`<c xmlns="urn:own" xmlns:p="urn:own-p" xmlns:q="urn:q" xml:id="a" xml:lang="fr"></c>`,
		canonicalChild(t, MakeC14N10RecCanonicalizer(),
			`<r xmlns="urn:r" xmlns:p="urn:p" xmlns:q="urn:q" xml:lang="en" xml:id="a"><c xmlns="urn:own" xmlns:p="urn:own-p" xml:lang="fr"/></r>`))
	require.Equal(t, `<c></c>`,
		canonicalChild(t, MakeC14N10RecCanonicalizer(), `<r xmlns="urn:r"><c xmlns=""/></r>`))
}

// TestExcC14NPrefixList covers the InclusiveNamespaces PrefixList, whose
// prefixes are output wherever they are in scope, even if they are not used.
func TestExcC14NPrefixList(t *testing.T) {
	c := func(list string) Canonicalizer { return MakeC14N10ExclusiveCanonicalizerWithPrefixList(list) }
	const doc = `<p:r xmlns:p="urn:p" xmlns="urn:d" xmlns:q="urn:q" xmlns:u="urn:u"><p:c><p:d xmlns:q="urn:q2"/></p:c></p:r>`

	whole := func(list string) string {
		parsed, err := xmltree.Parse([]byte(doc))
		require.NoError(t, err)
		got, err := c(list).Canonicalize(parsed.Root())
		require.NoError(t, err)
		return string(got)
	}
	require.Equal(t, `<p:r xmlns:p="urn:p"><p:c><p:d></p:d></p:c></p:r>`, whole(""))
	require.Equal(t, `<p:r xmlns="urn:d" xmlns:p="urn:p"><p:c><p:d></p:d></p:c></p:r>`, whole("#default"))
	require.Equal(t, `<p:r xmlns:p="urn:p" xmlns:q="urn:q"><p:c><p:d xmlns:q="urn:q2"></p:d></p:c></p:r>`, whole("q"))

	// Declarations on ancestors of the canonicalized element count too.
	require.Equal(t, `<p:c xmlns="urn:d" xmlns:p="urn:p" xmlns:q="urn:q"><p:d xmlns:q="urn:q2"></p:d></p:c>`,
		canonicalChild(t, c("#default q missing"), doc))
}

// TestSignedInfoPrefixList covers a CanonicalizationMethod with a PrefixList,
// which changes the bytes that the signature covers.
func TestSignedInfoPrefixList(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte(`<r xmlns="urn:d" ID="a"></r>`))
	const exc = "http://www.w3.org/2001/10/xml-exc-c14n#"
	signedInfo := func(ns string) string {
		return `<ds:SignedInfo` + ns + `><ds:CanonicalizationMethod Algorithm="` + exc + `"><ec:InclusiveNamespaces xmlns:ec="` + exc + `" PrefixList="xs #default"></ec:InclusiveNamespaces></ds:CanonicalizationMethod>` +
			`<ds:SignatureMethod Algorithm="` + RSASHA256SignatureMethod + `"></ds:SignatureMethod><ds:Reference URI="#a"><ds:Transforms>` +
			`<ds:Transform Algorithm="` + EnvelopedSignatureAlgorithmId.String() + `"></ds:Transform><ds:Transform Algorithm="` + exc + `"></ds:Transform></ds:Transforms>` +
			`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>` + base64.StdEncoding.EncodeToString(digest[:]) + `</ds:DigestValue></ds:Reference></ds:SignedInfo>`
	}
	signed := sha256.Sum256([]byte(signedInfo(` xmlns="urn:d" xmlns:ds="` + namespace + `" xmlns:xs="urn:xs"`)))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, signed[:])
	require.NoError(t, err)

	doc, err := xmltree.Parse([]byte(`<r xmlns="urn:d" xmlns:xs="urn:xs" ID="a"><ds:Signature xmlns:ds="` + namespace + `">` + signedInfo("") +
		`<ds:SignatureValue>` + base64.StdEncoding.EncodeToString(sig) + `</ds:SignatureValue></ds:Signature></r>`))
	require.NoError(t, err)
	_, err = (&Verifier{TrustedCerts: []*x509.Certificate{cert}}).Verify(doc.Root())
	require.NoError(t, err)
}
