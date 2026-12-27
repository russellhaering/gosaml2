package idp

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	saml2 "github.com/russellhaering/gosaml2/v2"
	"github.com/russellhaering/gosaml2/v2/internal/testutil/require"
	dsig "github.com/russellhaering/gosaml2/v2/internal/xmldsig"
	"github.com/russellhaering/gosaml2/v2/internal/xmltree"
	"github.com/russellhaering/gosaml2/v2/types"
)

const testSPID = "https://sp.test/metadata"

func TestUnsignedAssertionsAreRefused(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		responses, assertions, crypt bool
		insecure, wantErr            bool
	}{
		{name: "nothing signed", wantErr: true},
		{name: "nothing signed, allowed", insecure: true},
		{name: "assertion signed", assertions: true},
		{name: "response signed", responses: true},
		{name: "encrypted, only assertion signed", assertions: true, crypt: true, wantErr: true},
		{name: "encrypted, response signed", responses: true, crypt: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idp, _ := testIdentityProvider(t)
			idp.SignResponses, idp.SignAssertions, idp.InsecureAllowUnsigned = tc.responses, tc.assertions, tc.insecure
			idp.ServiceProviders[testSPID].EncryptAssertions = tc.crypt
			_, _, err := idp.BuildResponseDocument(testSPID, &AssertionParams{NameID: "user"})
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestLogoutMessagesAreAlwaysSigned(t *testing.T) {
	idp, _ := testIdentityProvider(t)
	idp.SignResponses = false

	req, err := idp.BuildLogoutRequestDocument(testSPID, "user", "", "")
	require.NoError(t, err)
	xml := string(req.XML)
	require.Contains(t, xml, "SignatureValue")

	body, err := idp.BuildLogoutResponseBodyPost(testSPID, saml2.StatusCodeSuccess, "_1", "https://sp.test/slo", "")
	require.NoError(t, err)
	require.Contains(t, decodeForm(t, string(body)), "SignatureValue")
}

func TestRecipientMustBeRegistered(t *testing.T) {
	idp, _ := testIdentityProvider(t)
	_, _, err := idp.BuildResponseDocument(testSPID, &AssertionParams{NameID: "user", Recipient: "https://evil.test/acs"})
	require.ErrorIs(t, err, saml2.ErrBadACSURL)

	_, _, err = idp.BuildResponseDocument(testSPID, nil)
	require.Error(t, err)
}

func TestMisconfiguredServiceProviderIsRejected(t *testing.T) {
	idp, _ := testIdentityProvider(t)
	idp.ServiceProviders["nil"] = nil
	idp.ServiceProviders["other"] = &SPConfig{EntityID: testSPID, ACSURLs: []string{"https://sp.test/acs"}}
	for _, id := range []string{"nil", "other"} {
		_, _, err := idp.BuildResponseDocument(id, &AssertionParams{NameID: "user"})
		require.ErrorIs(t, err, saml2.ErrUnknownSP)
	}
}

func TestSignedLogoutRequestNeedsDestination(t *testing.T) {
	ctx := context.Background()
	newIdP := func(t *testing.T) (*IdentityProvider, *dsig.Signer) {
		idp, _ := testIdentityProvider(t)
		ks, cert := testSPKeyStore(t)
		idp.ServiceProviders[testSPID].SigningCertificates[0] = cert
		return idp, &dsig.Signer{Key: ks.Signer, Certs: idp.ServiceProviders[testSPID].SigningCertificates}
	}
	message := func(destination string) string {
		x := buildTestLogoutRequestXML("_1", testSPID, "DEST", "user", "_s")
		if destination == "" {
			return strings.Replace(x, ` Destination="DEST"`, "", 1)
		}
		return strings.Replace(x, "DEST", destination, 1)
	}

	bindings := map[string]func(*testing.T, *IdentityProvider, *dsig.Signer, string) error{
		"POST": func(t *testing.T, idp *IdentityProvider, signer *dsig.Signer, x string) error {
			doc, err := xmltree.Parse([]byte(x))
			require.NoError(t, err)
			signed, err := signer.SignEnveloped(doc.Root())
			require.NoError(t, err)
			_, _, err = idp.ValidateEncodedLogoutRequestPOST(ctx, base64.StdEncoding.EncodeToString(signed.WriteToBytes()))
			return err
		},
		"Redirect": func(t *testing.T, idp *IdentityProvider, signer *dsig.Signer, x string) error {
			const alg = dsig.RSASHA256SignatureMethod
			encoded := encodeAuthnRequestRedirect(x)
			sig, err := signer.SignString(saml2.SignatureInputString(encoded, "", alg))
			require.NoError(t, err)
			_, _, err = idp.ValidateEncodedLogoutRequestRedirect(ctx, encoded, "", alg, base64.StdEncoding.EncodeToString(sig))
			return err
		},
	}
	for name, send := range bindings {
		t.Run(name, func(t *testing.T) {
			idp, signer := newIdP(t)
			require.NoError(t, send(t, idp, signer, message(idp.SLOURL)))
			require.ErrorIs(t, send(t, idp, signer, message("https://other-idp.test/slo")), saml2.ErrBadDestination)
			require.ErrorIs(t, send(t, idp, signer, message("")), saml2.ErrBadDestination)
			idp.InsecureAllowMissingLogoutDestination = true
			require.NoError(t, send(t, idp, signer, message("")))
		})
	}
}

func TestAuthnRequestInfoCarriesRequestedBehavior(t *testing.T) {
	idp, _ := testIdentityProvider(t)
	x := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_1" Version="2.0" ForceAuthn="true" IsPassive="1"><saml:Issuer>` + testSPID + `</saml:Issuer><samlp:NameIDPolicy Format="fmt"/></samlp:AuthnRequest>`
	info, err := idp.ValidateEncodedAuthnRequestPOST(context.Background(), base64.StdEncoding.EncodeToString([]byte(x)))
	require.NoError(t, err)
	require.True(t, info.ForceAuthn)
	require.True(t, info.IsPassive)
	require.Equal(t, "fmt", info.NameIDFormat)
}

func TestAuthnInstant(t *testing.T) {
	idp, _ := testIdentityProvider(t)
	body, err := idp.BuildResponseBodyPost(testSPID, &AssertionParams{NameID: "user", AuthnInstant: testTime.Add(-3 * time.Hour)}, "")
	require.NoError(t, err)
	require.Contains(t, decodeForm(t, string(body)), `AuthnInstant="`+testTime.Add(-3*time.Hour).UTC().Format(saml2.IssueInstantFormat)+`"`)
}

func TestConfigureFromSPMetadataSelectsPOSTEndpoints(t *testing.T) {
	ed := &types.EntityDescriptor{EntityID: testSPID, SPSSODescriptor: &types.SPSSODescriptor{
		AssertionConsumerServices: []types.IndexedEndpoint{
			{Binding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact", Location: "https://sp.test/artifact"},
			{Binding: saml2.BindingHttpPost, Location: "https://sp.test/first"},
			{Binding: saml2.BindingHttpPost, Location: "https://sp.test/default", IsDefault: true},
		},
	}}
	cfg, err := ConfigureFromSPMetadata(ed)
	require.NoError(t, err)
	require.Equal(t, []string{"https://sp.test/default", "https://sp.test/first"}, cfg.ACSURLs)

	ed.SPSSODescriptor.AssertionConsumerServices = ed.SPSSODescriptor.AssertionConsumerServices[:1]
	_, err = ConfigureFromSPMetadata(ed)
	require.Error(t, err)
}

// decodeForm returns the XML of the SAML message in an auto-submit form.
func decodeForm(t *testing.T, form string) string {
	t.Helper()
	for _, part := range strings.Split(form, `value="`)[1:] {
		value := strings.ReplaceAll(part[:strings.Index(part, `"`)], "&#43;", "+")
		if raw, err := base64.StdEncoding.DecodeString(value); err == nil && strings.HasPrefix(string(raw), "<") {
			return string(raw)
		}
	}
	t.Fatalf("no SAML message in form: %s", form)
	return ""
}

func TestResponsesOnlyGoToRegisteredURLs(t *testing.T) {
	idp, _ := testIdentityProvider(t)
	const evil = "https://evil.test/"

	_, err := idp.BuildErrorResponseDocument(testSPID, saml2.StatusCodeResponder, "_1", evil)
	require.ErrorIs(t, err, saml2.ErrBadACSURL)
	doc, err := idp.BuildErrorResponseDocument(testSPID, saml2.StatusCodeResponder, "_1", "")
	require.NoError(t, err)
	require.Contains(t, string(doc.XML), `Destination="`+idp.ServiceProviders[testSPID].ACSURLs[0]+`"`)

	_, err = idp.BuildLogoutResponseDocument(testSPID, saml2.StatusCodeSuccess, "_1", evil)
	require.ErrorIs(t, err, saml2.ErrBadDestination)
	_, err = idp.BuildLogoutResponseBodyPost(testSPID, saml2.StatusCodeSuccess, "_1", evil, "")
	require.ErrorIs(t, err, saml2.ErrBadDestination)

	// Metadata can name a separate endpoint for responses.
	idp.ServiceProviders[testSPID].SLOResponseURLs = []string{"https://sp.test/slo-response"}
	body, err := idp.BuildLogoutResponseBodyPost(testSPID, saml2.StatusCodeSuccess, "_1", "", "")
	require.NoError(t, err)
	require.Contains(t, string(body), "https://sp.test/slo-response")
}

func TestErrorResponseSignedWithoutSignResponses(t *testing.T) {
	idp, _ := testIdentityProvider(t)
	idp.SignResponses, idp.SignAssertions = false, true
	doc, err := idp.BuildErrorResponseDocument(testSPID, saml2.StatusCodeResponder, "_1", "")
	require.NoError(t, err)
	require.Contains(t, string(doc.XML), "SignatureValue")
}
