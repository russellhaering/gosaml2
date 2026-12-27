// Copyright 2016 Russell Haering et al.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package types

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	_ "crypto/sha256" // register the OAEP hashes
	_ "crypto/sha512"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// EncryptedKey contains the decryption key data from the saml2 core and xmlenc
// standards.
type EncryptedKey struct {
	// EncryptionMethod string `xml:"EncryptionMethod>Algorithm"`
	X509Data         string `xml:"KeyInfo>X509Data>X509Certificate"`
	CipherValue      string `xml:"CipherData>CipherValue"`
	EncryptionMethod EncryptionMethod
}

// EncryptionMethod specifies the type of encryption that was used.
type EncryptionMethod struct {
	Algorithm string `xml:",attr,omitempty"`
	//Digest method is present for algorithms like RSA-OAEP.
	//See https://www.w3.org/TR/xmlenc-core1/.
	//To convey the digest methods an entity supports,
	//DigestMethod in extensions element is used.
	//See http://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-metadata-algsupport.html.
	DigestMethod *DigestMethod `xml:",omitempty"`

	// MGF names the mask generation function used with MethodRSAOAEP2. If it is
	// absent, XML Encryption 1.1 specifies MGF1 with SHA-1.
	MGF *MGF `xml:"http://www.w3.org/2009/xmlenc11# MGF,omitempty"`
}

// MGF identifies an RSA-OAEP mask generation function.
type MGF struct {
	Algorithm string `xml:",attr,omitempty"`
}

// DigestMethod is a digest type specification
type DigestMethod struct {
	Algorithm string `xml:",attr,omitempty"`
}

// Well-known public-key encryption methods
const (
	MethodRSAOAEP  = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
	MethodRSAOAEP2 = "http://www.w3.org/2009/xmlenc11#rsa-oaep"
	MethodRSAv1_5  = "http://www.w3.org/2001/04/xmlenc#rsa-1_5"
)

// Well-known private key encryption methods
const (
	MethodAES128GCM    = "http://www.w3.org/2009/xmlenc11#aes128-gcm"
	MethodAES192GCM    = "http://www.w3.org/2009/xmlenc11#aes192-gcm"
	MethodAES256GCM    = "http://www.w3.org/2009/xmlenc11#aes256-gcm"
	MethodAES128CBC    = "http://www.w3.org/2001/04/xmlenc#aes128-cbc"
	MethodAES256CBC    = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
	MethodTripleDESCBC = "http://www.w3.org/2001/04/xmlenc#tripledes-cbc"
)

// Well-known hash methods
const (
	MethodSHA1   = "http://www.w3.org/2000/09/xmldsig#sha1"
	MethodSHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
	MethodSHA384 = "http://www.w3.org/2001/04/xmldsig-more#sha384"
	MethodSHA512 = "http://www.w3.org/2001/04/xmlenc#sha512"
)

// Mask generation functions for MethodRSAOAEP2.
const (
	MethodMGF1SHA1   = "http://www.w3.org/2009/xmlenc11#mgf1sha1"
	MethodMGF1SHA256 = "http://www.w3.org/2009/xmlenc11#mgf1sha256"
	MethodMGF1SHA384 = "http://www.w3.org/2009/xmlenc11#mgf1sha384"
	MethodMGF1SHA512 = "http://www.w3.org/2009/xmlenc11#mgf1sha512"
)

// No specification defines these identifiers, but gosaml2 v0 emitted and
// expected them, so they are still accepted when decrypting.
const (
	legacyMethodSHA256 = "http://www.w3.org/2000/09/xmldsig#sha256"
	legacyMethodSHA512 = "http://www.w3.org/2000/09/xmldsig#sha512"
)

// oaepHashes returns the digest and the candidate mask generation hashes, in
// the order to try them, for an RSA-OAEP EncryptionMethod.
func (em *EncryptionMethod) oaepHashes() (crypto.Hash, []crypto.Hash, error) {
	digest := crypto.SHA1
	if em.DigestMethod != nil {
		switch em.DigestMethod.Algorithm {
		case "", MethodSHA1:
		case MethodSHA256, legacyMethodSHA256:
			digest = crypto.SHA256
		case MethodSHA384:
			digest = crypto.SHA384
		case MethodSHA512, legacyMethodSHA512:
			digest = crypto.SHA512
		default:
			return 0, nil, fmt.Errorf("unsupported digest algorithm: %v", em.DigestMethod.Algorithm)
		}
	}

	if em.Algorithm == MethodRSAOAEP2 && em.MGF != nil {
		switch em.MGF.Algorithm {
		case MethodMGF1SHA1:
			return digest, []crypto.Hash{crypto.SHA1}, nil
		case MethodMGF1SHA256:
			return digest, []crypto.Hash{crypto.SHA256}, nil
		case MethodMGF1SHA384:
			return digest, []crypto.Hash{crypto.SHA384}, nil
		case MethodMGF1SHA512:
			return digest, []crypto.Hash{crypto.SHA512}, nil
		default:
			return 0, nil, fmt.Errorf("unsupported mask generation function: %v", em.MGF.Algorithm)
		}
	}

	// Without an MGF element the specification calls for MGF1 with SHA-1
	// whatever the digest is. Some implementations, including gosaml2 v0, use
	// the digest for both, so fall back to that.
	if digest == crypto.SHA1 {
		return digest, []crypto.Hash{crypto.SHA1}, nil
	}
	return digest, []crypto.Hash{crypto.SHA1, digest}, nil
}

// SHA-1 is commonly used for certificate fingerprints (openssl -fingerprint and ADFS thumbprint).
// SHA-1 is sufficient for our purposes here (error message).
func debugKeyFp(keyBytes []byte) string {
	if len(keyBytes) < 1 {
		return ""
	}
	hashFunc := sha1.New()
	hashFunc.Write(keyBytes)
	sum := strings.ToLower(hex.EncodeToString(hashFunc.Sum(nil)))
	var ret string
	for idx := 0; idx+1 < len(sum); idx += 2 {
		if idx == 0 {
			ret += sum[idx : idx+2]
		} else {
			ret += ":" + sum[idx:idx+2]
		}
	}
	return ret
}

// DecryptSymmetricKey returns an AES cipher that uses the key contained in the
// EncryptedKey.
func (ek *EncryptedKey) DecryptSymmetricKey(cert *tls.Certificate) (cipher.Block, error) {
	key, err := ek.decryptKey(cert)
	if err != nil {
		return nil, err
	}
	return aes.NewCipher(key)
}

func (ek *EncryptedKey) decryptKey(cert *tls.Certificate) ([]byte, error) {
	if len(cert.Certificate) < 1 {
		return nil, fmt.Errorf("decryption tls.Certificate has no public certs attached")
	}

	// The EncryptedKey may or may not include X509Data (certificate).
	// If included, the EncryptedKey certificate:
	// - is FYI only (fail if it does not match the SP certificate)
	// - is NOT used to decrypt CipherData
	if ek.X509Data != "" {
		if encCert, err := base64.StdEncoding.DecodeString(ek.X509Data); err != nil {
			return nil, fmt.Errorf("error decoding EncryptedKey certificate: %v", err)
		} else if !bytes.Equal(cert.Certificate[0], encCert) {
			return nil, fmt.Errorf("key decryption attempted with mismatched cert, SP cert(%.11s), assertion cert(%.11s)",
				debugKeyFp(cert.Certificate[0]), debugKeyFp(encCert))
		}
	}

	cipherText, err := base64.StdEncoding.DecodeString(ek.CipherValue)
	if err != nil {
		return nil, err
	}

	switch pk := cert.PrivateKey.(type) {
	case *rsa.PrivateKey:
		switch ek.EncryptionMethod.Algorithm {
		case "":
			return nil, fmt.Errorf("missing encryption algorithm")
		case MethodRSAOAEP, MethodRSAOAEP2:
			digest, mgfs, err := ek.EncryptionMethod.oaepHashes()
			if err != nil {
				return nil, err
			}

			var pt []byte
			for _, mgf := range mgfs {
				pt, err = pk.Decrypt(rand.Reader, cipherText, &rsa.OAEPOptions{Hash: digest, MGFHash: mgf})
				if err == nil {
					break
				}
			}
			if err != nil {
				return nil, fmt.Errorf("rsa internal error: %v", err)
			}

			return pt, nil
		case MethodRSAv1_5:
			// RSA PKCS#1 v1.5 key transport is vulnerable to Bleichenbacher's
			// chosen-ciphertext attack (CWE-780). It is no longer accepted.
			return nil, fmt.Errorf("RSA PKCS#1 v1.5 key transport is no longer supported due to Bleichenbacher attack vulnerability; IdP should use RSA-OAEP")
		default:
			return nil, fmt.Errorf("unsupported encryption algorithm: %s", ek.EncryptionMethod.Algorithm)
		}
	}
	return nil, fmt.Errorf("no cipher for decoding symmetric key")
}
