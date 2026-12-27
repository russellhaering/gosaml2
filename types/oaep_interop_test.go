package types

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/russellhaering/gosaml2/v2/internal/testutil/require"
)

// TestOAEPInterop decrypts keys wrapped by OpenSSL with every combination of
// digest and mask generation function that XML Encryption can describe.
func TestOAEPInterop(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is not installed")
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1)}, &x509.Certificate{SerialNumber: big.NewInt(1)}, &key.PublicKey, key)
	require.NoError(t, err)
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	dir := t.TempDir()
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	pubFile, inFile := filepath.Join(dir, "pub.pem"), filepath.Join(dir, "key")
	require.NoError(t, os.WriteFile(pubFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}), 0o600))
	require.NoError(t, os.WriteFile(inFile, make([]byte, 32), 0o600))

	wrap := func(t *testing.T, md, mgf string) string {
		out, err := exec.Command(openssl, "pkeyutl", "-encrypt", "-pubin", "-inkey", pubFile, "-in", inFile,
			"-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:"+md, "-pkeyopt", "rsa_mgf1_md:"+mgf).Output()
		require.NoError(t, err)
		return base64.StdEncoding.EncodeToString(out)
	}

	for _, tc := range []struct {
		name, method, digest, mgf string
		md, mgfMD                 string
		wantErr                   bool
	}{
		{"defaults", MethodRSAOAEP, "", "", "sha1", "sha1", false},
		{"mgf1p with SHA-256 digest", MethodRSAOAEP, MethodSHA256, "", "sha256", "sha1", false},
		{"mgf1p with SHA-512 digest", MethodRSAOAEP, MethodSHA512, "", "sha512", "sha1", false},
		{"xmlenc11 without MGF", MethodRSAOAEP2, MethodSHA256, "", "sha256", "sha1", false},
		{"xmlenc11 with MGF1-SHA256", MethodRSAOAEP2, MethodSHA256, MethodMGF1SHA256, "sha256", "sha256", false},
		{"xmlenc11 with MGF1-SHA1", MethodRSAOAEP2, MethodSHA256, MethodMGF1SHA1, "sha256", "sha1", false},
		{"xmlenc11 with SHA-384", MethodRSAOAEP2, MethodSHA384, MethodMGF1SHA384, "sha384", "sha384", false},
		{"undeclared MGF1-SHA256", MethodRSAOAEP, MethodSHA256, "", "sha256", "sha256", false},
		{"gosaml2 v0 digest identifier", MethodRSAOAEP, legacyMethodSHA256, "", "sha256", "sha256", false},
		{"declared MGF is not second-guessed", MethodRSAOAEP2, MethodSHA256, MethodMGF1SHA1, "sha256", "sha256", true},
		{"unknown MGF", MethodRSAOAEP2, MethodSHA256, "urn:nope", "sha256", "sha256", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ek := &EncryptedKey{CipherValue: wrap(t, tc.md, tc.mgfMD), EncryptionMethod: EncryptionMethod{Algorithm: tc.method}}
			if tc.digest != "" {
				ek.EncryptionMethod.DigestMethod = &DigestMethod{Algorithm: tc.digest}
			}
			if tc.mgf != "" {
				ek.EncryptionMethod.MGF = &MGF{Algorithm: tc.mgf}
			}
			_, err := ek.DecryptSymmetricKey(cert)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
