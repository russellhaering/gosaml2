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

// Package samltest holds helpers shared by the tests of several packages.
package samltest

import (
	"crypto/tls"

	"github.com/russellhaering/gosaml2/v2/internal/samlxml"
	"github.com/russellhaering/gosaml2/v2/internal/xmltree"
	"github.com/russellhaering/gosaml2/v2/types"
)

// DecryptAssertion decrypts and parses an EncryptedAssertion.
func DecryptAssertion(ea *types.EncryptedAssertion, cert *tls.Certificate) (*types.Assertion, error) {
	plaintext, err := ea.DecryptBytes(cert)
	if err != nil {
		return nil, err
	}
	doc, err := xmltree.Parse(plaintext)
	if err != nil {
		return nil, err
	}
	return samlxml.AssertionFromElement(doc.Root())
}
