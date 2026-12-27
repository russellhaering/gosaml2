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

// Package redirect reads the query string of the SAML HTTP-Redirect binding.
package redirect

import (
	"fmt"
	"net/url"
	"strings"
)

// Query is the decoded query of a message.
type Query struct {
	Message    string // the SAMLRequest or SAMLResponse, still compressed
	RelayState string
	SigAlg     string
	Signature  string

	// SignedContent is what the signature covers (SAML Bindings 3.4.4.1).
	SignedContent string
}

// deflateEncoding is the only message encoding that SAML defines, and the
// default when SAMLEncoding is absent.
const deflateEncoding = "urn:oasis:names:tc:SAML:2.0:bindings:URL-Encoding:DEFLATE"

// Parse reads the message in param, which is SAMLRequest or SAMLResponse. It
// rejects repeated parameters, because components that read different ones
// would disagree about what was signed. The signature covers the values as the
// sender encoded them, so SignedContent uses the original encoding.
func Parse(rawQuery, param string) (*Query, error) {
	raw := map[string]string{}
	values := map[string]string{}
	for _, pair := range strings.Split(rawQuery, "&") {
		rawKey, rawValue, _ := strings.Cut(pair, "=")
		key, err := url.QueryUnescape(rawKey)
		if err != nil {
			return nil, fmt.Errorf("invalid query parameter name: %w", err)
		}
		switch key {
		case "SAMLRequest", "SAMLResponse", "RelayState", "SigAlg", "Signature", "SAMLEncoding":
		default:
			continue
		}
		if _, ok := raw[key]; ok {
			return nil, fmt.Errorf("query parameter %s appears more than once", key)
		}
		value, err := url.QueryUnescape(rawValue)
		if err != nil {
			return nil, fmt.Errorf("invalid value for query parameter %s: %w", key, err)
		}
		raw[key], values[key] = rawValue, value
	}

	other := "SAMLResponse"
	if param == other {
		other = "SAMLRequest"
	}
	if _, ok := raw[other]; ok {
		return nil, fmt.Errorf("unexpected query parameter %s", other)
	}
	if values[param] == "" {
		return nil, fmt.Errorf("missing query parameter %s", param)
	}
	if encoding, ok := values["SAMLEncoding"]; ok && encoding != deflateEncoding {
		return nil, fmt.Errorf("unsupported SAMLEncoding %q", encoding)
	}

	signed := param + "=" + raw[param]
	if relayState, ok := raw["RelayState"]; ok {
		signed += "&RelayState=" + relayState
	}
	signed += "&SigAlg=" + raw["SigAlg"]

	return &Query{
		Message:       values[param],
		RelayState:    values["RelayState"],
		SigAlg:        values["SigAlg"],
		Signature:     values["Signature"],
		SignedContent: signed,
	}, nil
}

// FromValues builds a Query from decoded values. It has to assume that the
// sender encoded them as Go does.
func FromValues(param, message, relayState, sigAlg, signature string) *Query {
	signed := param + "=" + url.QueryEscape(message)
	if relayState != "" {
		signed += "&RelayState=" + url.QueryEscape(relayState)
	}
	signed += "&SigAlg=" + url.QueryEscape(sigAlg)
	return &Query{Message: message, RelayState: relayState, SigAlg: sigAlg, Signature: signature, SignedContent: signed}
}
