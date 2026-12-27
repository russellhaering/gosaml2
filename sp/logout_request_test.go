package sp

import (
	"context"
	"encoding/base64"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	saml2 "github.com/russellhaering/gosaml2/v2"
	"github.com/russellhaering/gosaml2/v2/internal/testutil/require"
)

func TestLogoutRequestAcceptedOnce(t *testing.T) {
	ctx := context.Background()
	sp, _ := securityTestSP(t)
	encoded := encodeResponse(signResponse(t, postLogoutRequestXML(t, sp, sp.SLOURL), sp))

	// Without a cache there is nothing to remember requests in.
	for i := 0; i < 2; i++ {
		_, err := sp.ValidateEncodedLogoutRequestPOST(ctx, encoded)
		require.NoError(t, err)
	}

	cache := NewMemoryAssertionReplayCache()
	cache.Clock = sp.Clock
	sp.AssertionReplayCache = cache
	_, err := sp.ValidateEncodedLogoutRequestPOST(ctx, encoded)
	require.NoError(t, err)
	_, err = sp.ValidateEncodedLogoutRequestPOST(ctx, encoded)
	require.ErrorIs(t, err, saml2.ErrReplay)

	// Unsigned requests must not fill the cache.
	sp.InsecureSkipSignatureValidation = true
	unsigned := strings.Replace(postLogoutRequestXML(t, sp, sp.SLOURL), "_lq1", "_lq2", 1)
	_, err = sp.ValidateEncodedLogoutRequestPOST(ctx, encodeResponse(unsigned))
	require.NoError(t, err)
	require.Equal(t, 1, cache.ids.len())
}

func TestLogoutRequestRequiredContents(t *testing.T) {
	ctx := context.Background()
	sp, _ := securityTestSP(t)
	valid := postLogoutRequestXML(t, sp, sp.SLOURL)
	const nameID = `<saml:NameID>user@example.com</saml:NameID>`

	req, err := sp.ValidateEncodedLogoutRequestPOST(ctx, encodeResponse(signResponse(t, strings.Replace(valid, nameID,
		nameID+`<samlp:SessionIndex>a</samlp:SessionIndex><samlp:SessionIndex>b</samlp:SessionIndex>`, 1), sp)))
	require.NoError(t, err)
	require.Equal(t, []string{"a", "b"}, req.SessionIndexes)

	for name, x := range map[string]string{
		"no NameID":       strings.Replace(valid, nameID, "", 1),
		"empty NameID":    strings.Replace(valid, nameID, "<saml:NameID></saml:NameID>", 1),
		"no ID":           strings.Replace(valid, ` ID="_lq1"`, "", 1),
		"wrong namespace": strings.Replace(valid, `xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"`, `xmlns:samlp="urn:other"`, 1),
	} {
		require.True(t, x != valid)
		_, err := sp.ValidateEncodedLogoutRequestPOST(ctx, encodeResponse(signResponse(t, x, sp)))
		require.Error(t, err, name)
	}
}

// TestLogoutRequestRedirectUsesRawQuery covers a sender that encodes the query
// differently from Go, as .NET does with its lowercase hex digits.
func TestLogoutRequestRedirectUsesRawQuery(t *testing.T) {
	sp, _ := securityTestSP(t)
	signer, err := sp.getSigner()
	require.NoError(t, err)
	const alg = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	escape := func(s string) string {
		s = url.QueryEscape(s)
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			if s[i] == '%' {
				b.WriteString(strings.ToLower(s[i : i+3]))
				i += 2
				continue
			}
			b.WriteByte(s[i])
		}
		return b.String()
	}
	query := "SAMLRequest=" + escape(deflateAndEncode(t, postLogoutRequestXML(t, sp, sp.SLOURL))) +
		"&RelayState=" + escape("a/b") + "&SigAlg=" + escape(alg)
	sig, err := signer.SignString(query)
	require.NoError(t, err)
	query += "&Signature=" + escape(base64.StdEncoding.EncodeToString(sig))

	r := httptest.NewRequest("GET", "/slo?"+query, nil)
	req, err := sp.ValidateLogoutRequestRedirect(r)
	require.NoError(t, err)
	require.Equal(t, "user@example.com", req.NameID.Value)

	// The decoded values are not enough to verify it.
	v := r.URL.Query()
	_, err = sp.ValidateEncodedLogoutRequestRedirect(context.Background(), v.Get("SAMLRequest"), v.Get("RelayState"), v.Get("SigAlg"), v.Get("Signature"))
	require.Error(t, err)

	for _, bad := range []string{query + "&RelayState=x", query + "&SAMLRequest=x", strings.Replace(query, "a%2fb", "a%2fc", 1)} {
		require.True(t, bad != query)
		_, err = sp.ValidateLogoutRequestRedirect(httptest.NewRequest("GET", "/slo?"+bad, nil))
		require.Error(t, err)
	}
}
