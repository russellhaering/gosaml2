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
	"encoding/base64"
	"fmt"
	"slices"
	"time"

	saml2 "github.com/russellhaering/gosaml2/v2"
	"github.com/russellhaering/gosaml2/v2/internal/uuid"
	xmltree "github.com/russellhaering/gosaml2/v2/internal/xmltree"
	"github.com/russellhaering/gosaml2/v2/types"
)

// AssertionParams contains the parameters for building a SAML assertion.
type AssertionParams struct {
	NameID               string
	NameIDFormat         string
	AuthnContext         string
	SessionIndex         string
	Attributes           []types.Attribute
	InResponseTo         string
	Recipient            string
	AudienceRestrictions []string

	// AuthnInstant is when the user authenticated. It defaults to the current
	// time, so set it when relying on an existing session: service providers
	// use it to decide whether the authentication is recent enough.
	AuthnInstant time.Time
}

// exportDocument serializes a message for use outside the library.
func exportDocument(el *xmltree.Element) (*saml2.Document, error) {
	doc := xmltree.NewDocument()
	doc.SetRoot(el)
	xml, err := doc.WriteToBytes()
	if err != nil {
		return nil, fmt.Errorf("error serializing message: %w", err)
	}
	return &saml2.Document{ID: el.SelectAttrValue("ID", ""), XML: xml}, nil
}

// registeredURL returns the URL to send a message to: the requested one, which
// must be registered for the service provider, or else the first registered one.
// Signed messages, and assertions above all, must not go anywhere else.
func registeredURL(sp *SPConfig, registered []string, requested string, reason error) (string, error) {
	if len(registered) == 0 {
		return "", &saml2.ValidationError{
			Reason: reason,
			Detail: fmt.Sprintf("no URL for this message is registered for SP %s", sp.EntityID),
		}
	}
	if requested == "" {
		return registered[0], nil
	}
	if !slices.Contains(registered, requested) {
		return "", &saml2.ValidationError{
			Reason: reason,
			Detail: fmt.Sprintf("%s is not registered for SP %s", requested, sp.EntityID),
		}
	}
	return requested, nil
}

// BuildResponseDocument builds a SAML Response XML document for the given SP,
// including a signed assertion with the provided parameters. It returns the
// document, the resolved ACS URL, and any error.
func (idp *IdentityProvider) BuildResponseDocument(spEntityID string, params *AssertionParams) (*saml2.Document, string, error) {
	sp, err := idp.lookupSP(spEntityID)
	if err != nil {
		return nil, "", err
	}

	if params == nil {
		return nil, "", fmt.Errorf("assertion parameters are required")
	}

	if !idp.InsecureAllowUnsigned {
		if !idp.SignResponses && !idp.SignAssertions {
			return nil, "", fmt.Errorf("refusing to issue an unsigned assertion: set SignResponses or SignAssertions")
		}
		if sp.EncryptAssertions && !idp.SignResponses {
			return nil, "", fmt.Errorf("refusing to issue an encrypted assertion in an unsigned response: set SignResponses")
		}
	}

	acsURL, err := registeredURL(sp, sp.ACSURLs, params.Recipient, saml2.ErrBadACSURL)
	if err != nil {
		return nil, "", err
	}

	assertionEl := idp.buildAssertion(sp, params, acsURL)

	responseEl := idp.buildResponse(params.InResponseTo, acsURL)

	if idp.SignAssertions {
		assertionEl.CreateAttr("xmlns:samlp", saml2.SAMLProtocolNamespace)
		assertionEl, err = idp.signElement(assertionEl)
		if err != nil {
			return nil, "", fmt.Errorf("error signing assertion: %w", err)
		}
	}

	if sp.EncryptAssertions {
		encryptedEl, err := idp.encryptAssertion(assertionEl, sp)
		if err != nil {
			return nil, "", err
		}
		responseEl.AddChild(encryptedEl)
	} else {
		responseEl.AddChild(assertionEl)
	}

	if idp.SignResponses {
		responseEl, err = idp.signElement(responseEl)
		if err != nil {
			return nil, "", fmt.Errorf("error signing response: %w", err)
		}
	}

	doc, err := exportDocument(responseEl)
	if err != nil {
		return nil, "", err
	}
	return doc, acsURL, nil
}

// BuildResponseBodyPost builds a SAML Response and returns an HTML auto-submit
// POST form targeting the SP's ACS URL. This is the typical way to deliver a
// SAML response via the HTTP-POST binding.
func (idp *IdentityProvider) BuildResponseBodyPost(spEntityID string, params *AssertionParams, relayState string) ([]byte, error) {
	doc, acsURL, err := idp.BuildResponseDocument(spEntityID, params)
	if err != nil {
		return nil, err
	}

	return saml2.BuildPOSTForm(acsURL, "SAMLResponse", base64.StdEncoding.EncodeToString(doc.XML), relayState)
}

// BuildErrorResponseDocument builds a SAML Response document with an error
// status code (e.g. StatusCodeResponder). Use this to communicate authentication
// failures back to the SP. The destination must be one of the SP's ACSURLs, and
// defaults to the first.
func (idp *IdentityProvider) BuildErrorResponseDocument(spEntityID, statusCode, inResponseTo, destination string) (*saml2.Document, error) {
	sp, err := idp.lookupSP(spEntityID)
	if err != nil {
		return nil, err
	}
	destination, err = registeredURL(sp, sp.ACSURLs, destination, saml2.ErrBadACSURL)
	if err != nil {
		return nil, err
	}

	responseEl := idp.buildResponse(inResponseTo, destination)

	statusEl := responseEl.SelectElement("samlp:Status")
	if statusEl != nil {
		responseEl.RemoveChild(statusEl)
	}
	statusEl = responseEl.CreateElement("samlp:Status")
	statusCodeEl := statusEl.CreateElement("samlp:StatusCode")
	statusCodeEl.CreateAttr("Value", statusCode)

	// There is no assertion to carry a signature, so the response needs one
	// even if SignResponses is not set.
	if idp.SignResponses || !idp.InsecureAllowUnsigned {
		responseEl, err = idp.signElement(responseEl)
		if err != nil {
			return nil, fmt.Errorf("error signing error response: %w", err)
		}
	}

	return exportDocument(responseEl)
}

func (idp *IdentityProvider) buildAssertion(sp *SPConfig, params *AssertionParams, acsURL string) *xmltree.Element {
	now := idp.now().UTC()
	assertionLifetime := idp.assertionLifetime()
	sessionLifetime := idp.sessionLifetime()

	assertionID := "_" + uuid.NewV4().String()

	assertionEl := xmltree.NewElement("saml:Assertion")
	assertionEl.CreateAttr("xmlns:saml", saml2.SAMLAssertionNamespace)
	assertionEl.CreateAttr("Version", "2.0")
	assertionEl.CreateAttr("ID", assertionID)
	assertionEl.CreateAttr("IssueInstant", now.Format(saml2.IssueInstantFormat))

	assertionEl.CreateElement("saml:Issuer").SetText(idp.EntityID)

	subjectEl := assertionEl.CreateElement("saml:Subject")
	nameIDEl := subjectEl.CreateElement("saml:NameID")
	nameIDFormat := params.NameIDFormat
	if nameIDFormat == "" {
		nameIDFormat = saml2.NameIdFormatTransient
	}
	nameIDEl.CreateAttr("Format", nameIDFormat)
	nameIDEl.SetText(params.NameID)

	subjectConfEl := subjectEl.CreateElement("saml:SubjectConfirmation")
	subjectConfEl.CreateAttr("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")
	subjectConfDataEl := subjectConfEl.CreateElement("saml:SubjectConfirmationData")
	if params.InResponseTo != "" {
		subjectConfDataEl.CreateAttr("InResponseTo", params.InResponseTo)
	}
	subjectConfDataEl.CreateAttr("NotOnOrAfter", now.Add(assertionLifetime).Format(saml2.IssueInstantFormat))
	subjectConfDataEl.CreateAttr("Recipient", acsURL)

	conditionsEl := assertionEl.CreateElement("saml:Conditions")
	conditionsEl.CreateAttr("NotBefore", now.Format(saml2.IssueInstantFormat))
	conditionsEl.CreateAttr("NotOnOrAfter", now.Add(assertionLifetime).Format(saml2.IssueInstantFormat))

	audiences := params.AudienceRestrictions
	if len(audiences) == 0 {
		audiences = []string{sp.EntityID}
	}
	audienceRestrictionEl := conditionsEl.CreateElement("saml:AudienceRestriction")
	for _, aud := range audiences {
		audienceRestrictionEl.CreateElement("saml:Audience").SetText(aud)
	}

	authnStatementEl := assertionEl.CreateElement("saml:AuthnStatement")
	authnInstant := now
	if !params.AuthnInstant.IsZero() {
		authnInstant = params.AuthnInstant.UTC()
	}
	authnStatementEl.CreateAttr("AuthnInstant", authnInstant.Format(saml2.IssueInstantFormat))
	authnStatementEl.CreateAttr("SessionNotOnOrAfter", now.Add(sessionLifetime).Format(saml2.IssueInstantFormat))
	sessionIndex := params.SessionIndex
	if sessionIndex == "" {
		sessionIndex = "_" + uuid.NewV4().String()
	}
	authnStatementEl.CreateAttr("SessionIndex", sessionIndex)

	authnContextEl := authnStatementEl.CreateElement("saml:AuthnContext")
	authnContextClassRef := params.AuthnContext
	if authnContextClassRef == "" {
		authnContextClassRef = saml2.AuthnContextPasswordProtectedTransport
	}
	authnContextEl.CreateElement("saml:AuthnContextClassRef").SetText(authnContextClassRef)

	if len(params.Attributes) > 0 {
		attrStatementEl := assertionEl.CreateElement("saml:AttributeStatement")
		for _, attr := range params.Attributes {
			attrEl := attrStatementEl.CreateElement("saml:Attribute")
			attrEl.CreateAttr("Name", attr.Name)
			if attr.FriendlyName != "" {
				attrEl.CreateAttr("FriendlyName", attr.FriendlyName)
			}
			if attr.NameFormat != "" {
				attrEl.CreateAttr("NameFormat", attr.NameFormat)
			}
			for _, val := range attr.Values {
				valEl := attrEl.CreateElement("saml:AttributeValue")
				valEl.CreateAttr("xmlns:xs", "http://www.w3.org/2001/XMLSchema")
				valEl.CreateAttr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance")
				if val.Type != "" {
					valEl.CreateAttr("xsi:type", val.Type)
				} else {
					valEl.CreateAttr("xsi:type", "xs:string")
				}
				valEl.SetText(val.Value)
			}
		}
	}

	return assertionEl
}

func (idp *IdentityProvider) buildResponse(inResponseTo, destination string) *xmltree.Element {
	now := idp.now().UTC()
	responseID := "_" + uuid.NewV4().String()

	responseEl := xmltree.NewElement("samlp:Response")
	responseEl.CreateAttr("xmlns:samlp", saml2.SAMLProtocolNamespace)
	responseEl.CreateAttr("xmlns:saml", saml2.SAMLAssertionNamespace)
	responseEl.CreateAttr("ID", responseID)
	responseEl.CreateAttr("Version", "2.0")
	responseEl.CreateAttr("IssueInstant", now.Format(saml2.IssueInstantFormat))
	responseEl.CreateAttr("Destination", destination)
	if inResponseTo != "" {
		responseEl.CreateAttr("InResponseTo", inResponseTo)
	}

	responseEl.CreateElement("saml:Issuer").SetText(idp.EntityID)

	statusEl := responseEl.CreateElement("samlp:Status")
	statusCodeEl := statusEl.CreateElement("samlp:StatusCode")
	statusCodeEl.CreateAttr("Value", saml2.StatusCodeSuccess)

	return responseEl
}
