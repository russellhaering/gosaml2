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

package sp

import (
	"encoding/xml"
	"fmt"
	"time"

	saml2 "github.com/russellhaering/gosaml2/v2"
	"github.com/russellhaering/gosaml2/v2/internal/samlxml"
	xmltree "github.com/russellhaering/gosaml2/v2/internal/xmltree"
	"github.com/russellhaering/gosaml2/v2/types"
)

// logoutRequestFromElement extracts a LogoutRequest from a
// samlp:LogoutRequest element.
func logoutRequestFromElement(el *xmltree.Element) (*saml2.LogoutRequest, error) {
	if err := samlxml.RequireElement(el, saml2.SAMLProtocolNamespace, "LogoutRequest"); err != nil {
		return nil, err
	}

	req := &saml2.LogoutRequest{
		XMLName:      xml.Name{Space: saml2.SAMLProtocolNamespace, Local: "LogoutRequest"},
		ID:           el.SelectAttrValue("ID", ""),
		Version:      el.SelectAttrValue("Version", ""),
		NotOnOrAfter: el.SelectAttrValue("NotOnOrAfter", ""),
		Destination:  el.SelectAttrValue("Destination", ""),
	}

	if v := el.SelectAttrValue("IssueInstant", ""); v != "" {
		ts, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return nil, fmt.Errorf("saml: invalid IssueInstant timestamp: %v", err)
		}
		req.IssueInstant = ts
	}

	issuer, err := el.SingleElement("Issuer")
	if err != nil {
		return nil, err
	}
	if issuer != nil {
		req.Issuer = &types.Issuer{
			XMLName: xml.Name{Space: saml2.SAMLAssertionNamespace, Local: "Issuer"},
			Value:   issuer.Text(),
		}
	}
	nameID, err := el.SingleElement("NameID")
	if err != nil {
		return nil, err
	}
	if nameID != nil {
		req.NameID = &types.NameID{
			XMLName:         xml.Name{Space: saml2.SAMLAssertionNamespace, Local: "NameID"},
			Format:          nameID.SelectAttrValue("Format", ""),
			NameQualifier:   nameID.SelectAttrValue("NameQualifier", ""),
			SPNameQualifier: nameID.SelectAttrValue("SPNameQualifier", ""),
			Value:           nameID.Text(),
		}
	}
	for _, child := range el.ChildElements() {
		if child.Tag == "SessionIndex" {
			req.SessionIndexes = append(req.SessionIndexes, child.Text())
		}
	}
	return req, nil
}
