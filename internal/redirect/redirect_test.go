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

package redirect

import (
	"testing"

	"github.com/russellhaering/gosaml2/v2/internal/testutil/require"
)

func TestParse(t *testing.T) {
	// The signature covers the original encoding, and always in this order.
	q, err := Parse("Signature=c2ln&x=1&SigAlg=http%3a%2f%2fa&RelayState=a%20b&SAMLRequest=ab%2b%3d", "SAMLRequest")
	require.NoError(t, err)
	require.Equal(t, "ab+=", q.Message)
	require.Equal(t, "a b", q.RelayState)
	require.Equal(t, "http://a", q.SigAlg)
	require.Equal(t, "c2ln", q.Signature)
	require.Equal(t, "SAMLRequest=ab%2b%3d&RelayState=a%20b&SigAlg=http%3a%2f%2fa", q.SignedContent)

	// An empty RelayState that was sent is part of what was signed.
	q, err = Parse("SAMLRequest=a&RelayState=&SigAlg=b", "SAMLRequest")
	require.NoError(t, err)
	require.Equal(t, "SAMLRequest=a&RelayState=&SigAlg=b", q.SignedContent)

	for _, raw := range []string{
		"",
		"SAMLResponse=a",
		"SAMLRequest=a&SAMLResponse=b",
		"SAMLRequest=a&SAMLRequest=b",
		"SAMLRequest=a&SAML%52equest=b",
		"SAMLRequest=a&RelayState=x&RelayState=y",
		"SAMLRequest=a&SigAlg=x&SigAlg=x",
		"SAMLRequest=a&Signature=x&Signature=y",
		"SAMLRequest=%zz",
		"SAMLRequest=a&SAMLEncoding=other",
	} {
		_, err := Parse(raw, "SAMLRequest")
		if err == nil {
			t.Errorf("%q was accepted", raw)
		}
	}
}
