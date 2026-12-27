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

package saml2

// Document is a SAML protocol message built by this library.
type Document struct {
	// ID is the message's ID attribute. A response to the message carries it as
	// InResponseTo, so store the ID of each request that is sent, for example
	// with sp.RequestTracker.
	ID string

	// XML is the serialized message, including its signature if it has one.
	// Changing it invalidates the signature.
	XML []byte
}
