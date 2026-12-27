package sp

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"html"
	"io"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	saml2 "github.com/russellhaering/gosaml2/v2"
	"github.com/russellhaering/gosaml2/v2/internal/testutil/require"
)

// TestAuthRedirectSignsQueryAndTracksRequest covers the whole redirect: the
// signature belongs in the query string rather than the XML, and the response
// to the request that was sent must be accepted by the tracker.
func TestAuthRedirectSignsQueryAndTracksRequest(t *testing.T) {
	sp, _ := securityTestSP(t)
	tracker := NewMemoryRequestTracker(time.Minute)
	sp.RequestTracker = tracker

	w := httptest.NewRecorder()
	require.NoError(t, sp.AuthRedirect(w, httptest.NewRequest("GET", "/login", nil), "relay"))

	u, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	q := u.Query()
	require.NotEmpty(t, q.Get("Signature"))
	require.NotEmpty(t, q.Get("SigAlg"))

	raw := inflateForTest(t, q.Get("SAMLRequest"))
	require.NotContains(t, raw, "SignatureValue")
	id := parseDocument(t, []byte(raw)).Root().SelectAttrValue("ID", "")

	require.NoError(t, tracker.ConsumeRequest(context.Background(), id))
	require.ErrorIs(t, tracker.ConsumeRequest(context.Background(), id), saml2.ErrReplay)
}

func TestAuthRedirectUsesPOSTBinding(t *testing.T) {
	sp, _ := securityTestSP(t)
	tracker := NewMemoryRequestTracker(time.Minute)
	sp.RequestTracker = tracker
	sp.IDPSSOBinding = saml2.BindingHttpPost

	w := httptest.NewRecorder()
	require.NoError(t, sp.AuthRedirect(w, httptest.NewRequest("GET", "/login", nil), "relay"))
	require.Equal(t, 200, w.Code)
	require.Empty(t, w.Header().Get("Location"))

	body := w.Body.String()
	require.Contains(t, body, sp.IDPSSOURL)
	_, rest, _ := strings.Cut(body, `name="SAMLRequest" value="`)
	value, _, _ := strings.Cut(rest, `"`)
	raw, err := base64.StdEncoding.DecodeString(html.UnescapeString(value))
	require.NoError(t, err)
	require.Contains(t, string(raw), "SignatureValue")
	require.NoError(t, tracker.ConsumeRequest(context.Background(), parseDocument(t, raw).Root().SelectAttrValue("ID", "")))
}

func TestDocumentIDMatchesXML(t *testing.T) {
	sp, _ := securityTestSP(t)
	for _, build := range []func() (*saml2.Document, error){
		sp.BuildAuthRequestDocument,
		sp.BuildAuthRequestDocumentNoSig,
		func() (*saml2.Document, error) { return sp.BuildLogoutRequestDocument("user", "") },
		func() (*saml2.Document, error) {
			return sp.BuildLogoutResponseDocument(saml2.StatusCodeSuccess, "_1")
		},
	} {
		doc, err := build()
		require.NoError(t, err)
		require.NotEmpty(t, doc.ID)
		require.Equal(t, doc.ID, parseDocument(t, doc.XML).Root().SelectAttrValue("ID", ""))
	}
}

func inflateForTest(t *testing.T, encoded string) string {
	t.Helper()
	compressed, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)
	raw, err := io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
	require.NoError(t, err)
	return string(raw)
}
