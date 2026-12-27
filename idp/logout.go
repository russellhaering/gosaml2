// Copyright 2025 Russell Haering et al.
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

package idp

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"net/http"
	"time"

	"github.com/russellhaering/gosaml2/v2/internal/redirect"

	saml2 "github.com/russellhaering/gosaml2/v2"
	"github.com/russellhaering/gosaml2/v2/internal/uuid"
	xmltree "github.com/russellhaering/gosaml2/v2/internal/xmltree"
	"github.com/russellhaering/gosaml2/v2/types"
)

// ReceivedLogoutRequest represents a received SAML LogoutRequest for IdP-side processing.
type ReceivedLogoutRequest struct {
	XMLName      xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol LogoutRequest"`
	ID           string   `xml:"ID,attr"`
	Version      string   `xml:"Version,attr"`
	IssueInstant string   `xml:"IssueInstant,attr"`

	// NotOnOrAfter is the request's own expiry. It was previously not modelled
	// at all, so an SP that supplied it could not have it honoured.
	NotOnOrAfter string `xml:"NotOnOrAfter,attr,omitempty"`

	Destination  string       `xml:"Destination,attr,omitempty"`
	Issuer       string       `xml:"Issuer"`
	NameID       types.NameID `xml:"NameID"`
	SessionIndex string       `xml:"SessionIndex,omitempty"`
}

// ValidateEncodedLogoutRequestPOST decodes and validates a base64-encoded
// LogoutRequest received via the HTTP-POST binding.
func (idp *IdentityProvider) ValidateEncodedLogoutRequestPOST(_ context.Context, encoded string) (*ReceivedLogoutRequest, *SPConfig, error) {
	raw, err := idp.decodePOSTRequest(encoded)
	if err != nil {
		return nil, nil, err
	}

	el, req, sp, err := idp.decodeAndValidateLogoutRequest(raw)
	if err != nil {
		return nil, nil, err
	}

	verified, err := idp.verifyPOSTSignature(sp, el, !sp.AllowUnsignedLogoutRequests)
	if err != nil {
		return nil, nil, err
	}

	if verified != nil {
		// Re-read everything from the bytes that were actually signed.
		_, req, _, err = idp.validateLogoutRequestElement(verified)
		if err != nil {
			return nil, nil, err
		}
		if req.Issuer != sp.EntityID {
			return nil, nil, &saml2.ValidationError{
				Reason: saml2.ErrBadIssuer,
				Detail: fmt.Sprintf("signed LogoutRequest Issuer %s does not match signing SP %s", req.Issuer, sp.EntityID),
			}
		}
		if err := idp.requireDestination("LogoutRequest", req.Destination); err != nil {
			return nil, nil, err
		}
	}

	return req, sp, nil
}

// ValidateEncodedLogoutRequestRedirect decodes and validates a LogoutRequest
// received via the HTTP-Redirect binding. It verifies the redirect signature
// if the SP requires signed requests or a signature is present.
//
// It has to assume that the sender percent-encoded the query as Go does, and
// cannot detect repeated parameters. Prefer ValidateLogoutRequestRedirect.
func (idp *IdentityProvider) ValidateEncodedLogoutRequestRedirect(_ context.Context, samlRequest, relayState, sigAlg, signature string) (*ReceivedLogoutRequest, *SPConfig, error) {
	return idp.validateLogoutRequestRedirect(redirect.FromValues("SAMLRequest", samlRequest, relayState, sigAlg, signature))
}

// ValidateLogoutRequestRedirect validates a LogoutRequest received via the
// HTTP-Redirect binding. It reads the query string of r, and rejects one that
// repeats a SAML parameter.
func (idp *IdentityProvider) ValidateLogoutRequestRedirect(r *http.Request) (*ReceivedLogoutRequest, *SPConfig, error) {
	q, err := redirect.Parse(r.URL.RawQuery, "SAMLRequest")
	if err != nil {
		return nil, nil, &saml2.ValidationError{Reason: saml2.ErrMalformed, Detail: err.Error()}
	}
	return idp.validateLogoutRequestRedirect(q)
}

func (idp *IdentityProvider) validateLogoutRequestRedirect(q *redirect.Query) (*ReceivedLogoutRequest, *SPConfig, error) {
	raw, err := idp.decodeRedirectRequest(q.Message)
	if err != nil {
		return nil, nil, err
	}

	_, req, sp, err := idp.decodeAndValidateLogoutRequest(raw)
	if err != nil {
		return nil, nil, err
	}

	// A LogoutRequest requires a signature regardless of the AuthnRequest
	// signing flag. Gating on that flag let an attacker strip SigAlg/Signature
	// and have a forged session-terminating message accepted in the default
	// configuration.
	if !sp.AllowUnsignedLogoutRequests || q.Signature != "" {
		if q.Signature == "" {
			return nil, nil, &saml2.ValidationError{
				Reason: saml2.ErrMissingSignature,
				Detail: "LogoutRequests must be signed but no signature was provided",
			}
		}
		if err := idp.verifyRedirectSignature(sp, q); err != nil {
			return nil, nil, err
		}
		if err := idp.requireDestination("LogoutRequest", req.Destination); err != nil {
			return nil, nil, err
		}
	}

	return req, sp, nil
}

// requireDestination rejects a signed request that does not name this identity
// provider's endpoint. A Destination that is present has already been compared
// with it. SAML requires it on signed messages so that one signed for a
// different identity provider cannot be forwarded here.
func (idp *IdentityProvider) requireDestination(kind, destination string) error {
	if destination != "" || idp.InsecureAllowMissingDestination {
		return nil
	}
	return &saml2.ValidationError{
		Reason: saml2.ErrBadDestination,
		Detail: fmt.Sprintf("signed %s has no Destination attribute "+
			"(set InsecureAllowMissingDestination to accept it)", kind),
	}
}

func (idp *IdentityProvider) decodeAndValidateLogoutRequest(raw []byte) (*xmltree.Element, *ReceivedLogoutRequest, *SPConfig, error) {
	doc, err := xmltree.Parse(raw)
	if err != nil {
		return nil, nil, nil, &saml2.ValidationError{
			Reason: saml2.ErrMalformed,
			Detail: fmt.Sprintf("XML validation failed: %v", err),
		}
	}

	return idp.validateLogoutRequestElement(doc.Root())
}

// validateLogoutRequestElement extracts and validates a LogoutRequest from an
// already parsed element, resolving the issuing SP.
func (idp *IdentityProvider) validateLogoutRequestElement(el *xmltree.Element) (*xmltree.Element, *ReceivedLogoutRequest, *SPConfig, error) {
	req, err := receivedLogoutRequestFromElement(el)
	if err != nil {
		return nil, nil, nil, &saml2.ValidationError{
			Reason: saml2.ErrMalformed,
			Detail: fmt.Sprintf("XML unmarshal error: %v", err),
		}
	}

	if req.ID == "" {
		return nil, nil, nil, &saml2.ValidationError{
			Reason: saml2.ErrMissingElement,
			Detail: "LogoutRequest missing ID attribute",
		}
	}

	if req.Version != "2.0" {
		return nil, nil, nil, &saml2.ValidationError{
			Reason: saml2.ErrBadVersion,
			Detail: fmt.Sprintf("expected 2.0, got %s", req.Version),
		}
	}

	if req.Issuer == "" {
		return nil, nil, nil, &saml2.ValidationError{
			Reason: saml2.ErrMalformed,
			Detail: "LogoutRequest missing Issuer",
		}
	}

	if req.NameID.Value == "" {
		return nil, nil, nil, &saml2.ValidationError{
			Reason: saml2.ErrMissingElement,
			Detail: "LogoutRequest missing NameID",
		}
	}

	if req.Destination != "" && req.Destination != idp.SLOURL {
		return nil, nil, nil, &saml2.ValidationError{
			Reason: saml2.ErrBadDestination,
			Detail: fmt.Sprintf("expected %s, got %s", idp.SLOURL, req.Destination),
		}
	}

	if err := idp.validateLogoutRequestFreshness(req); err != nil {
		return nil, nil, nil, err
	}

	sp, err := idp.lookupSP(req.Issuer)
	if err != nil {
		return nil, nil, nil, err
	}

	return el, req, sp, nil
}

// validateLogoutRequestFreshness bounds a LogoutRequest's age and honours its
// NotOnOrAfter.
func (idp *IdentityProvider) validateLogoutRequestFreshness(req *ReceivedLogoutRequest) error {
	if err := idp.validateIssueInstant("LogoutRequest", req.IssueInstant); err != nil {
		return err
	}

	now := idp.now()
	skew := idp.clockSkew()

	if req.NotOnOrAfter != "" {
		notOnOrAfter, err := time.Parse(time.RFC3339, req.NotOnOrAfter)
		if err != nil {
			return &saml2.ValidationError{
				Reason: saml2.ErrMalformed,
				Detail: fmt.Sprintf("cannot parse LogoutRequest.NotOnOrAfter %q as time", req.NotOnOrAfter),
			}
		}
		if !now.Add(-skew).Before(notOnOrAfter) {
			return &saml2.ValidationError{
				Reason: saml2.ErrExpired,
				Detail: fmt.Sprintf("LogoutRequest.NotOnOrAfter %s, now %s",
					req.NotOnOrAfter, now.Format(time.RFC3339)),
			}
		}
	}

	return nil
}

// validateIssueInstant bounds a request's age. Requests carry no mandatory
// expiry, so without a bound a captured signed request -- the redirect binding
// puts the whole thing in a URL, which persists in history, logs and Referer
// headers -- stays verifiable forever.
func (idp *IdentityProvider) validateIssueInstant(kind, value string) error {
	now := idp.now()
	skew := idp.clockSkew()

	if value == "" {
		return &saml2.ValidationError{
			Reason: saml2.ErrMissingElement,
			Detail: kind + " missing IssueInstant",
		}
	}

	issueInstant, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return &saml2.ValidationError{
			Reason: saml2.ErrMalformed,
			Detail: fmt.Sprintf("cannot parse %s.IssueInstant %q as time", kind, value),
		}
	}

	if now.Add(skew).Before(issueInstant) {
		return &saml2.ValidationError{
			Reason: saml2.ErrNotYetValid,
			Detail: fmt.Sprintf("%s.IssueInstant %s is in the future (now %s)",
				kind, value, now.Format(time.RFC3339)),
		}
	}

	if issueInstant.Add(idp.maxIssueInstantAge() + skew).Before(now) {
		return &saml2.ValidationError{
			Reason: saml2.ErrExpired,
			Detail: fmt.Sprintf("%s.IssueInstant %s is older than %s (now %s)",
				kind, value, idp.maxIssueInstantAge(), now.Format(time.RFC3339)),
		}
	}

	return nil
}

// BuildLogoutResponseDocument builds a signed LogoutResponse XML document. The
// destination must be one of the URLs registered for the SP's logout responses,
// and defaults to the first.
func (idp *IdentityProvider) BuildLogoutResponseDocument(spEntityID, statusCode, inResponseTo, destination string) (*saml2.Document, error) {
	doc, _, err := idp.logoutResponse(spEntityID, statusCode, inResponseTo, destination)
	return doc, err
}

// logoutResponse also returns the URL to send the response to.
func (idp *IdentityProvider) logoutResponse(spEntityID, statusCode, inResponseTo, destination string) (*saml2.Document, string, error) {
	sp, err := idp.lookupSP(spEntityID)
	if err != nil {
		return nil, "", err
	}
	urls := sp.SLOResponseURLs
	if len(urls) == 0 {
		urls = sp.SLOURLs
	}
	destination, err = registeredURL(sp, urls, destination, saml2.ErrBadDestination)
	if err != nil {
		return nil, "", err
	}

	responseEl := idp.buildLogoutResponse(statusCode, inResponseTo, destination)

	// Logout messages end sessions, so they are signed whatever
	// SignResponses says.
	if idp.SignResponses || !idp.InsecureAllowUnsigned {
		responseEl, err = idp.signElement(responseEl)
		if err != nil {
			return nil, "", fmt.Errorf("error signing logout response: %w", err)
		}
	}

	doc, err := exportDocument(responseEl)
	return doc, destination, err
}

// BuildLogoutResponseBodyPost builds a LogoutResponse and returns an HTML
// auto-submit POST form for the HTTP-POST binding.
func (idp *IdentityProvider) BuildLogoutResponseBodyPost(spEntityID, statusCode, inResponseTo, destination, relayState string) ([]byte, error) {
	doc, destination, err := idp.logoutResponse(spEntityID, statusCode, inResponseTo, destination)
	if err != nil {
		return nil, err
	}

	return saml2.BuildPOSTForm(destination, "SAMLResponse", base64.StdEncoding.EncodeToString(doc.XML), relayState)
}

// BuildLogoutRequestDocument builds a signed LogoutRequest XML document to
// initiate single logout with the given SP.
func (idp *IdentityProvider) BuildLogoutRequestDocument(spEntityID, nameID, nameIDFormat, sessionIndex string) (*saml2.Document, error) {
	sp, err := idp.lookupSP(spEntityID)
	if err != nil {
		return nil, err
	}

	destination := ""
	if len(sp.SLOURLs) > 0 {
		destination = sp.SLOURLs[0]
	}

	now := idp.now().UTC()
	requestID := "_" + uuid.NewV4().String()

	logoutRequestEl := xmltree.NewElement("samlp:LogoutRequest")
	logoutRequestEl.CreateAttr("xmlns:samlp", saml2.SAMLProtocolNamespace)
	logoutRequestEl.CreateAttr("xmlns:saml", saml2.SAMLAssertionNamespace)
	logoutRequestEl.CreateAttr("ID", requestID)
	logoutRequestEl.CreateAttr("Version", "2.0")
	logoutRequestEl.CreateAttr("IssueInstant", now.Format(saml2.IssueInstantFormat))
	if destination != "" {
		logoutRequestEl.CreateAttr("Destination", destination)
	}

	logoutRequestEl.CreateElement("saml:Issuer").SetText(idp.EntityID)

	nameIDEl := logoutRequestEl.CreateElement("saml:NameID")
	if nameIDFormat != "" {
		nameIDEl.CreateAttr("Format", nameIDFormat)
	}
	nameIDEl.SetText(nameID)

	if sessionIndex != "" {
		logoutRequestEl.CreateElement("samlp:SessionIndex").SetText(sessionIndex)
	}

	// Logout messages end sessions, so they are signed whatever
	// SignResponses says.
	if idp.SignResponses || !idp.InsecureAllowUnsigned {
		logoutRequestEl, err = idp.signElement(logoutRequestEl)
		if err != nil {
			return nil, fmt.Errorf("error signing logout request: %w", err)
		}
	}

	return exportDocument(logoutRequestEl)
}

func (idp *IdentityProvider) buildLogoutResponse(statusCode, inResponseTo, destination string) *xmltree.Element {
	now := idp.now().UTC()
	responseID := "_" + uuid.NewV4().String()

	responseEl := xmltree.NewElement("samlp:LogoutResponse")
	responseEl.CreateAttr("xmlns:samlp", saml2.SAMLProtocolNamespace)
	responseEl.CreateAttr("xmlns:saml", saml2.SAMLAssertionNamespace)
	responseEl.CreateAttr("ID", responseID)
	responseEl.CreateAttr("Version", "2.0")
	responseEl.CreateAttr("IssueInstant", now.Format(saml2.IssueInstantFormat))
	if destination != "" {
		responseEl.CreateAttr("Destination", destination)
	}
	if inResponseTo != "" {
		responseEl.CreateAttr("InResponseTo", inResponseTo)
	}

	responseEl.CreateElement("saml:Issuer").SetText(idp.EntityID)

	statusEl := responseEl.CreateElement("samlp:Status")
	statusCodeEl := statusEl.CreateElement("samlp:StatusCode")
	statusCodeEl.CreateAttr("Value", statusCode)

	return responseEl
}
