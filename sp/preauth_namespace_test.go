package sp

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/russellhaering/gosaml2/v2/internal/testutil/require"
)

func namespaceDecls(from, n int) string {
	var b strings.Builder
	for i := from; i < from+n; i++ {
		fmt.Fprintf(&b, ` xmlns:p%d="u"`, i)
	}
	return b.String()
}

// TestPreAuthNamespaceScopeIsBounded covers documents in which many elements
// each declare a namespace while many others are in scope. Copying the scope for
// each one let a 10 KB compressed response allocate gigabytes. It measures
// allocation because that does not depend on the speed of the machine.
func TestPreAuthNamespaceScopeIsBounded(t *testing.T) {
	sp, _ := securityTestSP(t)
	sp.RequestTracker = nil
	base := makeValidResponse(sp)
	start := strings.Index(base, "<samlp:Response")
	if start < 0 {
		start = strings.Index(base, "<saml2p:Response")
	}
	require.True(t, start >= 0)
	open := start + strings.Index(base[start:], ">")
	end := strings.LastIndex(base, "</")
	_, id, _ := strings.Cut(base[start:open], ` ID="`)
	id, _, _ = strings.Cut(id, `"`)

	build := func(rootDecls, body string) string {
		return base[:open] + rootDecls + base[open:end] + body + base[end:]
	}
	signature := func(before, inSignedInfo string) string {
		return `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` + before +
			`<ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>` +
			`<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>` +
			`<ds:Reference URI="#` + id + `"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>` +
			`<ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>` + inSignedInfo +
			`</ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>`
	}
	var chain strings.Builder
	for d := 0; d < 90; d++ {
		chain.WriteString("<c" + namespaceDecls(d*250, 250) + ">")
	}
	chain.WriteString(strings.Repeat(`<l xmlns:z="1"/>`, 850) + strings.Repeat("</c>", 90))

	const n = 100_000
	wide := namespaceDecls(0, 240)
	for name, raw := range map[string]string{
		"children of the response":  build(wide, strings.Repeat(`<x xmlns:a="1"/>`, n)),
		"children named Signature":  build(wide, strings.Repeat(`<Signature xmlns:a="1"/>`, n)),
		"children of the signature": build(wide, signature(strings.Repeat(`<x xmlns:a="1"/>`, n), "")),
		"deep chain in SignedInfo":  build("", signature("", chain.String())),
		"deep chain in response":    build("", chain.String()),
	} {
		t.Run(name, func(t *testing.T) {
			wire := deflateAndEncode(t, raw)
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, err := sp.ValidateEncodedResponse(context.Background(), wire)
			runtime.ReadMemStats(&after)
			require.Error(t, err)

			// These take at most about 130 MB, and took 550 MB to 1.8 GB
			// when scopes were not bounded.
			allocated := (after.TotalAlloc - before.TotalAlloc) >> 20
			t.Logf("wire=%d raw=%d allocated=%d MB: %.90v", len(wire), len(raw), allocated, err)
			if allocated > 300 {
				t.Errorf("rejecting a %d byte request allocated %d MB", len(wire), allocated)
			}
		})
	}
}
