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

package sp

import (
	"context"
	"fmt"
	"time"

	saml2 "github.com/russellhaering/gosaml2/v2"
	"github.com/russellhaering/gosaml2/v2/types"
)

// Well-known methods of subject confirmation
const (
	SubjMethodBearer = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
)

// validateAssertionConditions enforces the security-critical SAML2 constraints
// in an assertion's Conditions element: the NotBefore/NotOnOrAfter validity
// window and AudienceRestriction. It is invoked by Validate for *every*
// assertion, so that callers of ValidateEncodedResponse (not just
// RetrieveAssertionInfo) get these checks.
func (sp *ServiceProvider) validateAssertionConditions(assertion *types.Assertion) error {
	now := sp.now()
	skew := sp.clockSkew()

	conditions := assertion.Conditions
	if conditions == nil {
		return &saml2.ValidationError{Reason: saml2.ErrMissingElement, Detail: "Conditions"}
	}

	if conditions.NotBefore != "" {
		notBefore, err := time.Parse(time.RFC3339, conditions.NotBefore)
		if err != nil {
			return &saml2.ValidationError{Reason: saml2.ErrMalformed, Detail: fmt.Sprintf("cannot parse NotBefore %q as time", conditions.NotBefore)}
		}

		if now.Add(skew).Before(notBefore) {
			return &saml2.ValidationError{
				Reason: saml2.ErrNotYetValid,
				Detail: fmt.Sprintf("NotBefore %s, now %s", conditions.NotBefore, now.Format(time.RFC3339)),
			}
		}
	}

	if conditions.NotOnOrAfter == "" {
		return &saml2.ValidationError{Reason: saml2.ErrMissingElement, Detail: "NotOnOrAfter attribute on Conditions"}
	}

	notOnOrAfter, err := time.Parse(time.RFC3339, conditions.NotOnOrAfter)
	if err != nil {
		return &saml2.ValidationError{Reason: saml2.ErrMalformed, Detail: fmt.Sprintf("cannot parse NotOnOrAfter %q as time", conditions.NotOnOrAfter)}
	}

	if !now.Add(-skew).Before(notOnOrAfter) {
		return &saml2.ValidationError{
			Reason: saml2.ErrExpired,
			Detail: fmt.Sprintf("Conditions.NotOnOrAfter %s, now %s", conditions.NotOnOrAfter, now.Format(time.RFC3339)),
		}
	}

	// Audience restriction is what scopes an assertion to a relying party, so
	// an unset AudienceURIs is a missing security control rather than a policy
	// of "nothing to check". Leaving it silently unenforced meant the zero
	// value disabled the check with no error and no opt-in.
	if len(sp.AudienceURIs) == 0 {
		if !sp.InsecureSkipAudienceValidation {
			return &saml2.ValidationError{
				Reason: saml2.ErrAudienceMismatch,
				Detail: "AudienceURIs is not configured, so this SP cannot verify it is an " +
					"intended audience: set AudienceURIs, or InsecureSkipAudienceValidation " +
					"to rely on SubjectConfirmationData.Recipient alone",
			}
		}
		return nil
	}

	// An assertion with no AudienceRestriction at all is not scoped to any
	// service provider. Treating that as "no restriction to check" would
	// let an assertion the IdP never bound to this SP satisfy a configured
	// audience policy, so require at least one restriction to be present.
	if len(conditions.AudienceRestrictions) == 0 {
		return &saml2.ValidationError{
			Reason: saml2.ErrAudienceMismatch,
			Detail: "assertion has no AudienceRestriction",
		}
	}

	for _, audienceRestriction := range conditions.AudienceRestrictions {
		matched := false

		for _, audience := range audienceRestriction.Audiences {
			for _, uri := range sp.AudienceURIs {
				if audience.Value == uri {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}

		if !matched {
			return &saml2.ValidationError{Reason: saml2.ErrAudienceMismatch}
		}
	}

	return nil
}

// extractAssertionConditionInfo copies advisory (non-security) fields from an
// assertion's Conditions element into info. The security-critical validation is
// performed separately by validateAssertionConditions during Validate.
func (sp *ServiceProvider) extractAssertionConditionInfo(assertion *types.Assertion, info *AssertionInfo) {
	conditions := assertion.Conditions
	if conditions == nil {
		return
	}

	if conditions.OneTimeUse != nil {
		info.OneTimeUse = true
	}

	proxyRestriction := conditions.ProxyRestriction
	if proxyRestriction != nil {
		proxyRestrictionInfo := &ProxyRestriction{
			Count:    proxyRestriction.Count,
			Audience: []string{},
		}

		for _, audience := range proxyRestriction.Audience {
			proxyRestrictionInfo.Audience = append(proxyRestrictionInfo.Audience, audience.Value)
		}

		info.ProxyRestriction = proxyRestrictionInfo
	}
}

// Validate ensures that the assertion passed is valid for the current Service
// Provider.
func (sp *ServiceProvider) Validate(response *types.Response) error {
	err := sp.validateResponseAttributes(response)
	if err != nil {
		return err
	}

	if len(response.Assertions) == 0 {
		return &saml2.ValidationError{Reason: saml2.ErrMissingAssertion}
	}

	issuer := response.Issuer
	if issuer == nil {
		return &saml2.ValidationError{Reason: saml2.ErrMissingElement, Detail: "Issuer"}
	}

	if err := sp.validateIssuer(response.Issuer); err != nil {
		return err
	}

	status := response.Status
	if status == nil {
		return &saml2.ValidationError{Reason: saml2.ErrMissingElement, Detail: "Status"}
	}

	statusCode := status.StatusCode
	if statusCode == nil {
		return &saml2.ValidationError{Reason: saml2.ErrMissingElement, Detail: "StatusCode"}
	}

	if statusCode.Value != saml2.StatusCodeSuccess {
		return &saml2.ValidationError{
			Reason: saml2.ErrBadStatus,
			Detail: fmt.Sprintf("expected %s, got %s", saml2.StatusCodeSuccess, statusCode.Value),
		}
	}

	skew := sp.clockSkew()
	now := sp.now()

	for _, assertion := range response.Assertions {
		if assertion.Version != "2.0" {
			return &saml2.ValidationError{
				Reason: saml2.ErrBadVersion,
				Detail: fmt.Sprintf("expected assertion version 2.0, got %s", assertion.Version),
			}
		}

		issuer = assertion.Issuer
		if issuer == nil {
			return &saml2.ValidationError{Reason: saml2.ErrMissingElement, Detail: "Issuer"}
		}
		if err := sp.validateIssuer(assertion.Issuer); err != nil {
			return err
		}

		subject := assertion.Subject
		if subject == nil {
			return &saml2.ValidationError{Reason: saml2.ErrMissingElement, Detail: "Subject"}
		}

		if len(subject.SubjectConfirmations) == 0 {
			return &saml2.ValidationError{Reason: saml2.ErrMissingElement, Detail: "SubjectConfirmation"}
		}

		// The SAML schema permits multiple SubjectConfirmations; the subject
		// is confirmed if at least one is a valid bearer confirmation. Try
		// each and accept on the first that validates; if none does, surface
		// the first failure (identical to the old single-confirmation error
		// for the common one-confirmation case).
		var confirmationErr error
		confirmed := false
		for i := range subject.SubjectConfirmations {
			if err := sp.validateBearerConfirmation(&subject.SubjectConfirmations[i], now, skew); err != nil {
				if confirmationErr == nil {
					confirmationErr = err
				}
				continue
			}
			confirmed = true
			break
		}
		if !confirmed {
			return confirmationErr
		}

		// Enforce the assertion's Conditions (validity window + audience) for
		// every assertion, not just the first one extracted by
		// RetrieveAssertionInfo.
		if err := sp.validateAssertionConditions(&assertion); err != nil {
			return err
		}
	}

	return nil
}

// validateBearerConfirmation checks a single SubjectConfirmation as a bearer
// confirmation: the method must be bearer, and the SubjectConfirmationData
// must name this SP as Recipient and fall within its validity window. It
// returns nil when the confirmation is valid. The caller accepts an assertion
// if any of its confirmations validates.
func (sp *ServiceProvider) validateBearerConfirmation(sc *types.SubjectConfirmation, now time.Time, skew time.Duration) error {
	if sc.Method != SubjMethodBearer {
		return &saml2.ValidationError{
			Reason: saml2.ErrMalformed,
			Detail: fmt.Sprintf("unsupported SubjectConfirmation method %s", sc.Method),
		}
	}

	scd := sc.SubjectConfirmationData
	if scd == nil {
		return &saml2.ValidationError{Reason: saml2.ErrMissingElement, Detail: "SubjectConfirmationData"}
	}

	if scd.Recipient != sp.ACSURL {
		return &saml2.ValidationError{
			Reason: saml2.ErrBadRecipient,
			Detail: fmt.Sprintf("expected %s, got %s", sp.ACSURL, scd.Recipient),
		}
	}

	if scd.NotBefore != "" {
		notBefore, err := time.Parse(time.RFC3339, scd.NotBefore)
		if err != nil {
			return &saml2.ValidationError{
				Reason: saml2.ErrMalformed,
				Detail: fmt.Sprintf("cannot parse SubjectConfirmationData.NotBefore %q as time", scd.NotBefore),
			}
		}
		if now.Add(skew).Before(notBefore) {
			return &saml2.ValidationError{
				Reason: saml2.ErrNotYetValid,
				Detail: fmt.Sprintf("SubjectConfirmationData.NotBefore %s, now %s", scd.NotBefore, now.Format(time.RFC3339)),
			}
		}
	}

	if scd.NotOnOrAfter == "" {
		return &saml2.ValidationError{Reason: saml2.ErrMissingElement, Detail: "NotOnOrAfter attribute on SubjectConfirmationData"}
	}

	notOnOrAfter, err := time.Parse(time.RFC3339, scd.NotOnOrAfter)
	if err != nil {
		return &saml2.ValidationError{
			Reason: saml2.ErrMalformed,
			Detail: fmt.Sprintf("cannot parse SubjectConfirmationData.NotOnOrAfter %q as time", scd.NotOnOrAfter),
		}
	}

	if !now.Add(-skew).Before(notOnOrAfter) {
		return &saml2.ValidationError{
			Reason: saml2.ErrExpired,
			Detail: fmt.Sprintf("NotOnOrAfter %s, now %s", scd.NotOnOrAfter, now.Format(time.RFC3339)),
		}
	}

	return nil
}

// validateIssueInstant bounds how far a message's IssueInstant may be from now.
// Logout messages carry no mandatory expiry, so without this a captured signed
// message stays acceptable indefinitely.
func (sp *ServiceProvider) validateIssueInstant(kind string, issueInstant time.Time) error {
	if issueInstant.IsZero() {
		return &saml2.ValidationError{
			Reason: saml2.ErrMissingElement,
			Detail: fmt.Sprintf("%s missing IssueInstant", kind),
		}
	}

	now := sp.now()
	skew := sp.clockSkew()

	if now.Add(skew).Before(issueInstant) {
		return &saml2.ValidationError{
			Reason: saml2.ErrNotYetValid,
			Detail: fmt.Sprintf("%s IssueInstant %s is in the future (now %s)",
				kind, issueInstant.Format(time.RFC3339), now.Format(time.RFC3339)),
		}
	}

	if issueInstant.Add(sp.maxIssueInstantAge() + skew).Before(now) {
		return &saml2.ValidationError{
			Reason: saml2.ErrExpired,
			Detail: fmt.Sprintf("%s IssueInstant %s is older than %s (now %s)",
				kind, issueInstant.Format(time.RFC3339), sp.maxIssueInstantAge(), now.Format(time.RFC3339)),
		}
	}

	return nil
}

// validateLogoutDestination binds a logout message to this service provider's
// SLO endpoint.
//
// SAML Core requires a signed protocol message delivered through the user agent
// to carry a Destination attribute naming the endpoint it was sent to, and the
// recipient to verify it matches, precisely so a signed message cannot be
// forwarded to a different endpoint. Comparing Destination only when it was
// present left nothing binding a signed logout message to this SP: on the
// redirect binding the signature covers only SAMLRequest/RelayState/SigAlg and
// not the URL the message was delivered to, so a message the IdP signed for a
// sibling SP in the same federation validated here too, and a LogoutRequest
// names the session the application then terminates.
//
// An unsigned message is left to the caller's own trust decision -- there is no
// signature to forward in the first place.
func (sp *ServiceProvider) validateLogoutDestination(kind, destination string, signatureValidated bool) error {
	if destination == "" {
		if !signatureValidated || sp.InsecureAllowMissingLogoutDestination {
			return nil
		}
		return &saml2.ValidationError{
			Reason: saml2.ErrBadDestination,
			Detail: fmt.Sprintf("signed %s has no Destination attribute, so nothing binds it to this "+
				"service provider's SLO endpoint %q (set InsecureAllowMissingLogoutDestination to accept it)",
				kind, sp.SLOURL),
		}
	}

	if destination != sp.SLOURL {
		return &saml2.ValidationError{
			Reason: saml2.ErrBadDestination,
			Detail: fmt.Sprintf("expected %s, got %s", sp.SLOURL, destination),
		}
	}

	return nil
}

// ValidateDecodedLogoutResponse validates a previously decoded and
// signature-verified LogoutResponse, checking issuer, status, destination,
// and version.
func (sp *ServiceProvider) ValidateDecodedLogoutResponse(response *types.LogoutResponse) error {
	err := sp.validateLogoutResponseAttributes(response)
	if err != nil {
		return err
	}

	if err := sp.validateIssueInstant("LogoutResponse", response.IssueInstant); err != nil {
		return err
	}

	issuer := response.Issuer
	if issuer == nil {
		return &saml2.ValidationError{Reason: saml2.ErrMissingElement, Detail: "Issuer"}
	}

	if err := sp.validateIssuer(response.Issuer); err != nil {
		return err
	}

	status := response.Status
	if status == nil {
		return &saml2.ValidationError{Reason: saml2.ErrMissingElement, Detail: "Status"}
	}

	statusCode := status.StatusCode
	if statusCode == nil {
		return &saml2.ValidationError{Reason: saml2.ErrMissingElement, Detail: "StatusCode"}
	}

	if statusCode.Value != saml2.StatusCodeSuccess {
		return &saml2.ValidationError{
			Reason: saml2.ErrBadStatus,
			Detail: fmt.Sprintf("expected %s, got %s", saml2.StatusCodeSuccess, statusCode.Value),
		}
	}

	return nil
}

// validateLogoutResponseInResponseTo binds a LogoutResponse to a LogoutRequest
// this service provider actually issued, and consumes the request ID so the
// same response cannot complete a logout flow twice.
//
// This mirrors the login contract exactly: the application stores the ID of
// each request it sends (the library generates but does not store them), and
// the library consumes it when the matching response arrives. Without it a
// LogoutResponse was accepted on the strength of its signature alone, so a
// captured one -- or one naming a request that was never sent -- could complete
// a pending logout flow.
//
// Doing nothing when no RequestTracker is configured keeps the same posture as
// the login path, where correlation is likewise only possible with one.
func (sp *ServiceProvider) validateLogoutResponseInResponseTo(ctx context.Context, response *types.LogoutResponse) error {
	if sp.RequestTracker == nil {
		return nil
	}

	if response.InResponseTo == "" {
		return &saml2.ValidationError{
			Reason: saml2.ErrReplay,
			Detail: "LogoutResponse has no InResponseTo to correlate with a pending LogoutRequest",
		}
	}

	return sp.RequestTracker.ConsumeRequest(ctx, response.InResponseTo)
}

// ValidateDecodedLogoutRequest validates a previously decoded and
// signature-verified LogoutRequest, checking issuer, destination, version,
// and NotOnOrAfter expiry.
func (sp *ServiceProvider) ValidateDecodedLogoutRequest(request *saml2.LogoutRequest) error {
	err := sp.validateLogoutRequestAttributes(request)
	if err != nil {
		return err
	}

	if err := sp.validateIssueInstant("LogoutRequest", request.IssueInstant); err != nil {
		return err
	}

	issuer := request.Issuer
	if issuer == nil {
		return &saml2.ValidationError{Reason: saml2.ErrMissingElement, Detail: "Issuer"}
	}

	if err := sp.validateIssuer(request.Issuer); err != nil {
		return err
	}

	if request.NotOnOrAfter != "" {
		notOnOrAfter, err := time.Parse(time.RFC3339, request.NotOnOrAfter)
		if err != nil {
			return &saml2.ValidationError{
				Reason: saml2.ErrMalformed,
				Detail: fmt.Sprintf("cannot parse LogoutRequest.NotOnOrAfter %q as time", request.NotOnOrAfter),
			}
		}
		skew := sp.clockSkew()
		now := sp.now()
		if !now.Add(-skew).Before(notOnOrAfter) {
			return &saml2.ValidationError{
				Reason: saml2.ErrExpired,
				Detail: fmt.Sprintf("LogoutRequest.NotOnOrAfter %s, now %s", request.NotOnOrAfter, now.Format(time.RFC3339)),
			}
		}
	}

	return nil
}

// validateInResponseTo enforces the correlation between a response and the
// request it claims to answer, and consumes the single-use identifiers that
// keep a captured response from being replayed.
//
// The Response envelope is not necessarily signed -- in the common
// assertion-signed deployment it is entirely attacker-controlled -- so its
// InResponseTo is cross-checked against the signed
// SubjectConfirmationData.InResponseTo. That comparison needs no RequestTracker
// and runs unconditionally: gating it on one let an attacker satisfy
// AllowIDPInitiated=false by inventing an envelope InResponseTo, and let a
// signed assertion bound to one request be presented as the answer to another.
func (sp *ServiceProvider) validateInResponseTo(ctx context.Context, response *types.Response) error {
	inResponseTo := response.InResponseTo

	if inResponseTo == "" {
		if !sp.AllowIDPInitiated {
			return &saml2.ValidationError{
				Reason: saml2.ErrReplay,
				Detail: "missing InResponseTo and IdP-initiated SSO is not allowed",
			}
		}
		// An unsolicited response answers no request, so no bearer
		// confirmation may claim to.
		if err := sp.checkUnsolicitedConfirmations(response); err != nil {
			return err
		}
		return sp.consumeAssertions(ctx, response)
	}

	if err := sp.checkSolicitedConfirmations(response, inResponseTo); err != nil {
		return err
	}

	if sp.RequestTracker != nil {
		if err := sp.RequestTracker.ConsumeRequest(ctx, inResponseTo); err != nil {
			return err
		}
	}

	return sp.consumeAssertions(ctx, response)
}

// checkUnsolicitedConfirmations rejects a bearer confirmation that names an
// InResponseTo when the response claims to be unsolicited.
func (sp *ServiceProvider) checkUnsolicitedConfirmations(response *types.Response) error {
	for _, assertion := range response.Assertions {
		if assertion.Subject == nil {
			continue
		}
		for i := range assertion.Subject.SubjectConfirmations {
			sc := &assertion.Subject.SubjectConfirmations[i]
			if sc.Method != SubjMethodBearer || sc.SubjectConfirmationData == nil {
				continue
			}
			if sc.SubjectConfirmationData.InResponseTo != "" {
				return &saml2.ValidationError{
					Reason: saml2.ErrReplay,
					Detail: "unsolicited response contains SubjectConfirmationData.InResponseTo",
				}
			}
		}
	}
	return nil
}

// checkSolicitedConfirmations requires every bearer confirmation to name the
// request the response claims to answer.
func (sp *ServiceProvider) checkSolicitedConfirmations(response *types.Response, inResponseTo string) error {
	for _, assertion := range response.Assertions {
		if assertion.Subject == nil {
			continue
		}
		for i := range assertion.Subject.SubjectConfirmations {
			sc := &assertion.Subject.SubjectConfirmations[i]
			scd := sc.SubjectConfirmationData
			if scd == nil {
				continue
			}
			if sc.Method == SubjMethodBearer && scd.InResponseTo == "" {
				return &saml2.ValidationError{
					Reason: saml2.ErrReplay,
					Detail: fmt.Sprintf("SubjectConfirmationData.InResponseTo is missing for Response.InResponseTo %s", inResponseTo),
				}
			}
			// Any SubjectConfirmationData that names an InResponseTo must match
			// our request: a mismatch on any confirmation is a replay signal.
			if scd.InResponseTo != "" && scd.InResponseTo != inResponseTo {
				return &saml2.ValidationError{
					Reason: saml2.ErrReplay,
					Detail: fmt.Sprintf("SubjectConfirmationData.InResponseTo %s does not match Response.InResponseTo %s", scd.InResponseTo, inResponseTo),
				}
			}
		}
	}
	return nil
}

// consumeAssertions records each assertion as used, so a captured response
// cannot be presented twice.
//
// Consuming the request ID only bounds solicited flows. An unsolicited response
// has no request ID to consume, so without an assertion cache a captured
// IdP-initiated response mints a fresh session on every submission until its
// validity window closes. A cache is therefore required when AllowIDPInitiated
// is enabled, and to honour saml:OneTimeUse.
func (sp *ServiceProvider) consumeAssertions(ctx context.Context, response *types.Response) error {
	if sp.AssertionReplayCache == nil {
		if sp.InsecureAllowIDPInitiatedReplay {
			return nil
		}

		if sp.AllowIDPInitiated {
			return &saml2.ValidationError{
				Reason: saml2.ErrReplay,
				Detail: "AllowIDPInitiated requires an AssertionReplayCache: an unsolicited " +
					"response has no request ID to consume, so replay can only be prevented by " +
					"recording assertion IDs (set AssertionReplayCache, or " +
					"InsecureAllowIDPInitiatedReplay to accept replay)",
			}
		}

		// A solicited response is already single-use: the RequestTracker
		// consumed the request ID it answers. Only complain about OneTimeUse
		// when nothing else bounds reuse.
		if response.InResponseTo != "" && sp.RequestTracker != nil {
			return nil
		}
		for _, assertion := range response.Assertions {
			if assertion.Conditions != nil && assertion.Conditions.OneTimeUse != nil {
				return &saml2.ValidationError{
					Reason: saml2.ErrReplay,
					Detail: "assertion carries a OneTimeUse condition but nothing bounds reuse: " +
						"configure an AssertionReplayCache (or a RequestTracker for solicited flows)",
				}
			}
		}
		return nil
	}

	skew := sp.clockSkew()
	for _, assertion := range response.Assertions {
		if assertion.ID == "" {
			return &saml2.ValidationError{
				Reason: saml2.ErrMissingElement,
				Detail: "assertion has no ID attribute to track for replay",
			}
		}

		// Bound retention by the assertion's own validity window: past that it
		// is rejected on its Conditions regardless. validateAssertionConditions
		// has already required NotOnOrAfter to be present and parseable.
		expiresAt := sp.now().Add(skew)
		if assertion.Conditions != nil && assertion.Conditions.NotOnOrAfter != "" {
			if notOnOrAfter, err := time.Parse(time.RFC3339, assertion.Conditions.NotOnOrAfter); err == nil {
				expiresAt = notOnOrAfter.Add(skew)
			}
		}

		// The assertion is also unusable once every bearer confirmation has
		// expired, which is often much sooner.
		if confirmedUntil := latestBearerExpiry(assertion.Subject).Add(skew); confirmedUntil.Before(expiresAt) {
			expiresAt = confirmedUntil
		}

		if err := sp.AssertionReplayCache.ConsumeAssertion(ctx, assertion.ID, expiresAt); err != nil {
			return err
		}
	}

	return nil
}

// latestBearerExpiry returns the latest NotOnOrAfter of the subject's bearer
// confirmations. Any one of them is enough to confirm the subject, so replay is
// possible until the last one expires.
func latestBearerExpiry(subject *types.Subject) time.Time {
	var latest time.Time
	if subject == nil {
		return latest
	}
	for i := range subject.SubjectConfirmations {
		sc := &subject.SubjectConfirmations[i]
		if sc.Method != SubjMethodBearer || sc.SubjectConfirmationData == nil {
			continue
		}
		t, err := time.Parse(time.RFC3339, sc.SubjectConfirmationData.NotOnOrAfter)
		if err == nil && t.After(latest) {
			latest = t
		}
	}
	return latest
}

// validateIssuer checks that a message or assertion was issued by the configured
// identity provider. Trusting its certificate is not enough, because some
// providers sign for many tenants with the same key.
func (sp *ServiceProvider) validateIssuer(issuer *types.Issuer) error {
	if sp.IDPEntityID == "" {
		if sp.InsecureSkipIssuerValidation {
			return nil
		}
		return &saml2.ValidationError{
			Reason: saml2.ErrBadIssuer,
			Detail: "IDPEntityID is not configured, so the issuer cannot be checked: set it, " +
				"or InsecureSkipIssuerValidation to rely on IDPCertificates alone",
		}
	}
	if issuer.Value != sp.IDPEntityID {
		return &saml2.ValidationError{
			Reason: saml2.ErrBadIssuer,
			Detail: fmt.Sprintf("expected %s, got %s", sp.IDPEntityID, issuer.Value),
		}
	}
	return nil
}
