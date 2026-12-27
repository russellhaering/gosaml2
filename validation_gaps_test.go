package saml2

import (
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/require"
)

const (
	testIssuer   = "https://idp.example.com"
	testACS      = "https://sp.example.com/acs"
	testAudience = "https://sp.example.com"
)

type assertionFixture struct {
	conditions      string // the whole element
	confirmationXML string // extra attributes for SubjectConfirmationData
}

type validationFixture struct {
	t   *testing.T
	now time.Time
	sp  *SAMLServiceProvider
	ks  dsig.X509KeyStore
}

func newValidationFixture(t *testing.T) *validationFixture {
	now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	ks := testKeyStore(t, now)
	_, cert, err := ks.GetKeyPair()
	require.NoError(t, err)

	sp := getSAMLServiceProvider(t, cert)
	sp.IdentityProviderIssuer = testIssuer
	sp.AssertionConsumerServiceURL = testACS
	sp.AudienceURI = testAudience
	return &validationFixture{t: t, now: now, sp: sp, ks: ks}
}

func (f *validationFixture) time(offset time.Duration) string {
	return f.now.Add(offset).Format(time.RFC3339)
}

func (f *validationFixture) sign(doc string) string {
	parsed := etree.NewDocument()
	require.NoError(f.t, parsed.ReadFromString(doc))
	signed, err := dsig.NewDefaultSigningContext(f.ks).SignEnveloped(parsed.Root())
	require.NoError(f.t, err)

	out := etree.NewDocument()
	out.SetRoot(signed)
	str, err := out.WriteToString()
	require.NoError(f.t, err)
	return base64.StdEncoding.EncodeToString([]byte(str))
}

// conditions returns a Conditions element. No AudienceRestriction is included if
// audience is empty.
func (f *validationFixture) conditions(notBefore, notOnOrAfter time.Duration, audience string) string {
	restriction := ""
	if audience != "" {
		restriction = `<saml:AudienceRestriction><saml:Audience>` + audience + `</saml:Audience></saml:AudienceRestriction>`
	}
	return fmt.Sprintf(`<saml:Conditions NotBefore="%s" NotOnOrAfter="%s">%s</saml:Conditions>`,
		f.time(notBefore), f.time(notOnOrAfter), restriction)
}

func (f *validationFixture) retrieve(assertions ...assertionFixture) (*AssertionInfo, error) {
	body := ""
	for i, a := range assertions {
		body += fmt.Sprintf(`<saml:Assertion ID="_a%d" Version="2.0" IssueInstant="%s"><saml:Issuer>%s</saml:Issuer>`+
			`<saml:Subject><saml:NameID>user%d</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">`+
			`<saml:SubjectConfirmationData Recipient="%s" NotOnOrAfter="%s" %s/></saml:SubjectConfirmation></saml:Subject>%s`+
			`<saml:AttributeStatement/></saml:Assertion>`,
			i, f.time(0), testIssuer, i, testACS, f.time(time.Hour), a.confirmationXML, a.conditions)
	}
	return f.sp.RetrieveAssertionInfo(f.sign(fmt.Sprintf(
		`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" `+
			`ID="_r" Version="2.0" IssueInstant="%s"><saml:Issuer>%s</saml:Issuer>`+
			`<samlp:Status><samlp:StatusCode Value="%s"/></samlp:Status>%s</samlp:Response>`,
		f.time(0), testIssuer, StatusCodeSuccess, body)))
}

func TestMissingAudienceRestriction(t *testing.T) {
	f := newValidationFixture(t)
	unrestricted := assertionFixture{conditions: f.conditions(-time.Hour, time.Hour, "")}

	info, err := f.retrieve(unrestricted)
	require.NoError(t, err)
	require.True(t, info.WarningInfo.NotInAudience)
	require.False(t, info.WarningInfo.InvalidTime)

	info, err = f.retrieve(assertionFixture{conditions: f.conditions(-time.Hour, time.Hour, testAudience)})
	require.NoError(t, err)
	require.False(t, info.WarningInfo.NotInAudience)

	// There is no audience to require
	f.sp.AudienceURI = ""
	info, err = f.retrieve(unrestricted)
	require.NoError(t, err)
	require.False(t, info.WarningInfo.NotInAudience)
}

func TestWarningsCoverAllAssertions(t *testing.T) {
	f := newValidationFixture(t)
	valid := assertionFixture{conditions: f.conditions(-time.Hour, time.Hour, testAudience)}

	for name, tt := range map[string]struct {
		conditions                 string
		notInAudience, invalidTime bool
		oneTimeUse                 bool
	}{
		"valid":          {conditions: valid.conditions},
		"wrong audience": {conditions: f.conditions(-time.Hour, time.Hour, "https://other.example.com"), notInAudience: true},
		"expired":        {conditions: f.conditions(-2*time.Hour, -time.Hour, testAudience), invalidTime: true},
		"missing":        {conditions: "", notInAudience: true, invalidTime: true},
		"malformed":      {conditions: `<saml:Conditions NotBefore="x" NotOnOrAfter="y"/>`, notInAudience: true, invalidTime: true},
		"single use": {conditions: fmt.Sprintf(`<saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction>`+
			`<saml:Audience>%s</saml:Audience></saml:AudienceRestriction><saml:OneTimeUse/></saml:Conditions>`,
			f.time(-time.Hour), f.time(time.Hour), testAudience), oneTimeUse: true},
	} {
		t.Run(name, func(t *testing.T) {
			info, err := f.retrieve(valid, assertionFixture{conditions: tt.conditions})
			require.NoError(t, err)
			require.Len(t, info.Assertions, 2)
			require.Equal(t, "user0", info.NameID)
			require.Equal(t, tt.notInAudience, info.WarningInfo.NotInAudience)
			require.Equal(t, tt.invalidTime, info.WarningInfo.InvalidTime)
			require.Equal(t, tt.oneTimeUse, info.WarningInfo.OneTimeUse)
		})
	}
}

func TestSubjectConfirmationNotBefore(t *testing.T) {
	f := newValidationFixture(t)
	assertion := func(notBefore string) assertionFixture {
		return assertionFixture{
			conditions:      f.conditions(-time.Hour, time.Hour, testAudience),
			confirmationXML: `NotBefore="` + notBefore + `"`,
		}
	}

	_, err := f.retrieve(assertion(f.time(0)))
	require.NoError(t, err)

	_, err = f.retrieve(assertion("invalid"))
	require.ErrorContains(t, err, "Error parsing NotBefore")

	early := assertion(f.time(3 * time.Minute))
	_, err = f.retrieve(early)
	require.ErrorContains(t, err, "Not yet valid NotBefore value")

	f.sp.ClockSkew = 3 * time.Minute
	_, err = f.retrieve(early)
	require.NoError(t, err)
}

func TestLogoutRequestExpiry(t *testing.T) {
	f := newValidationFixture(t)
	validate := func(attr string) (*LogoutRequest, error) {
		return f.sp.ValidateEncodedLogoutRequestPOST(f.sign(fmt.Sprintf(
			`<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" `+
				`ID="_l" Version="2.0" IssueInstant="%s" %s><saml:Issuer>%s</saml:Issuer><saml:NameID>user</saml:NameID></samlp:LogoutRequest>`,
			f.time(-time.Hour), attr, testIssuer)))
	}
	expiry := func(offset time.Duration) string { return `NotOnOrAfter="` + f.time(offset) + `"` }

	// NotOnOrAfter is optional
	_, err := validate("")
	require.NoError(t, err)

	request, err := validate(expiry(time.Second))
	require.NoError(t, err)
	require.Equal(t, f.time(time.Second), request.NotOnOrAfter)

	_, err = validate(`NotOnOrAfter="invalid"`)
	require.ErrorContains(t, err, "Error parsing NotOnOrAfter")

	// The bound is exclusive
	_, err = validate(expiry(0))
	require.ErrorContains(t, err, "Expired NotOnOrAfter value")

	f.sp.ClockSkew = time.Minute
	_, err = validate(expiry(0))
	require.NoError(t, err)
	_, err = validate(expiry(-time.Minute))
	require.ErrorContains(t, err, "Expired NotOnOrAfter value")
}
