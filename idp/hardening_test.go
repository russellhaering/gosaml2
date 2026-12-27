package idp

import (
	"context"
	"encoding/base64"
	"net/http/httptest"
	"net/url"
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
			idp.InsecureAllowMissingDestination = true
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

// signedAuthnRequests returns functions that sign an AuthnRequest and validate
// it over each binding.
func signedAuthnRequests(t *testing.T) (*IdentityProvider, map[string]func(string) (*AuthnRequestInfo, error)) {
	idp, _ := testIdentityProvider(t)
	ks, cert := testSPKeyStore(t)
	sp := idp.ServiceProviders[testSPID]
	sp.SigningCertificates[0] = cert
	signer := &dsig.Signer{Key: ks.Signer, Certs: sp.SigningCertificates}
	return idp, map[string]func(string) (*AuthnRequestInfo, error){
		"POST": func(x string) (*AuthnRequestInfo, error) {
			doc, err := xmltree.Parse([]byte(x))
			require.NoError(t, err)
			signed, err := signer.SignEnveloped(doc.Root())
			require.NoError(t, err)
			return idp.ValidateEncodedAuthnRequestPOST(context.Background(), encodeAuthnRequestPOST(string(signed.WriteToBytes())))
		},
		"Redirect": func(x string) (*AuthnRequestInfo, error) {
			const alg = dsig.RSASHA256SignatureMethod
			query := saml2.SignatureInputString(encodeAuthnRequestRedirect(x), "relay", alg)
			sig, err := signer.SignString(query)
			require.NoError(t, err)
			query += "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig))

			_, err = idp.ValidateAuthnRequestRedirect(httptest.NewRequest("GET", "/sso?"+query+"&RelayState=other", nil))
			require.Error(t, err)
			return idp.ValidateAuthnRequestRedirect(httptest.NewRequest("GET", "/sso?"+query, nil))
		},
	}
}

func TestSignedAuthnRequestFreshnessAndDestination(t *testing.T) {
	valid := buildTestAuthnRequestXML("_1", testSPID, "https://idp.test/sso", "https://sp.test/acs")
	noDestination := strings.Replace(valid, ` Destination="https://idp.test/sso"`, "", 1)
	idp, send := signedAuthnRequests(t)
	for binding, validate := range send {
		t.Run(binding, func(t *testing.T) {
			idp.Clock = func() time.Time { return testTime.Add(4 * time.Minute) }
			_, err := validate(valid)
			require.NoError(t, err)
			_, err = validate(noDestination)
			require.ErrorIs(t, err, saml2.ErrBadDestination)
			_, err = validate(strings.Replace(valid, ` IssueInstant="2025-06-01T12:00:00Z"`, "", 1))
			require.ErrorIs(t, err, saml2.ErrMissingElement)

			idp.Clock = func() time.Time { return testTime.Add(7 * time.Minute) }
			_, err = validate(valid)
			require.ErrorIs(t, err, saml2.ErrExpired)
			idp.Clock = func() time.Time { return testTime.Add(-2 * time.Minute) }
			_, err = validate(valid)
			require.ErrorIs(t, err, saml2.ErrNotYetValid)

			// Anyone can write a new unsigned request, so its age means nothing.
			idp.Clock = func() time.Time { return testTime.Add(time.Hour) }
			_, err = idp.ValidateEncodedAuthnRequestPOST(context.Background(), encodeAuthnRequestPOST(noDestination))
			require.NoError(t, err)
		})
	}
}

func TestAuthnRequestOptionsAreNotIgnored(t *testing.T) {
	idp, _ := testIdentityProvider(t)
	sp := idp.ServiceProviders[testSPID]
	sp.ACSURLs = append(sp.ACSURLs, "https://sp.test/acs2")
	base := buildTestAuthnRequestXML("_1", testSPID, "https://idp.test/sso", "https://sp.test/acs")
	const acs = ` AssertionConsumerServiceURL="https://sp.test/acs"`
	send := func(old, new string) (*AuthnRequestInfo, error) {
		require.Contains(t, base, old)
		return idp.ValidateEncodedAuthnRequestPOST(context.Background(), encodeAuthnRequestPOST(strings.Replace(base, old, new, 1)))
	}

	info, err := send(acs, acs+` ForceAuthn=" true " IsPassive="1"`)
	require.NoError(t, err)
	require.True(t, info.ForceAuthn && info.IsPassive)
	_, err = send(acs, acs+` ForceAuthn="TRUE"`)
	require.ErrorIs(t, err, saml2.ErrMalformed)
	_, err = send("bindings:HTTP-POST", "bindings:HTTP-Artifact")
	require.ErrorIs(t, err, saml2.ErrMalformed)

	// Without known indexes the default is used.
	info, err = send(acs, ` AssertionConsumerServiceIndex="7"`)
	require.NoError(t, err)
	require.Equal(t, "https://sp.test/acs", info.ACSURL)

	sp.ACSURLsByIndex = map[int]string{7: "https://sp.test/acs2", 8: "https://unregistered.test/"}
	info, err = send(acs, ` AssertionConsumerServiceIndex="7"`)
	require.NoError(t, err)
	require.Equal(t, "https://sp.test/acs2", info.ACSURL)
	for _, index := range []string{"0", "8", "x"} {
		_, err = send(acs, ` AssertionConsumerServiceIndex="`+index+`"`)
		require.ErrorIs(t, err, saml2.ErrBadACSURL)
	}
}

func TestPOSTRequestSizeLimit(t *testing.T) {
	idp, _ := testIdentityProvider(t)
	x := buildTestAuthnRequestXML("_1", testSPID, "https://idp.test/sso", "https://sp.test/acs")
	idp.MaximumDecompressedBodySize = int64(len(x))
	_, err := idp.ValidateEncodedAuthnRequestPOST(context.Background(), encodeAuthnRequestPOST(x))
	require.NoError(t, err)
	_, err = idp.ValidateEncodedAuthnRequestPOST(context.Background(), encodeAuthnRequestPOST(x+" "))
	require.ErrorIs(t, err, saml2.ErrMalformed)
}

func TestLogoutRequestNeedsNameID(t *testing.T) {
	idp, _ := testIdentityProvider(t)
	idp.ServiceProviders[testSPID].AllowUnsignedLogoutRequests = true
	x := buildTestLogoutRequestXML("_1", testSPID, "https://idp.test/slo", "", "_s")
	_, _, err := idp.ValidateEncodedLogoutRequestPOST(context.Background(), base64.StdEncoding.EncodeToString([]byte(x)))
	require.ErrorIs(t, err, saml2.ErrMissingElement)
}
