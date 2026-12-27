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
	"context"
	"sync"
	"time"

	saml2 "github.com/russellhaering/gosaml2/v2"
)

// RequestTracker stores and verifies SAML request IDs for InResponseTo
// validation, preventing replay attacks.
type RequestTracker interface {
	// StoreRequest persists a request ID so it can be verified later.
	StoreRequest(ctx context.Context, id string) error
	// ConsumeRequest verifies that a request ID was previously stored
	// and removes it. Returns ErrReplay if the ID is not recognized.
	ConsumeRequest(ctx context.Context, id string) error
}

const (
	defaultRequestExpiry      = 10 * time.Minute
	defaultMaxTrackedRequests = 100_000
)

// MemoryRequestTracker is an in-memory RequestTracker. It removes expired
// entries as it is used, so it requires no goroutines or Close(). The zero
// value is ready to use, with a 10 minute expiry.
//
// It is only correct for a single process. A deployment running several SP
// instances needs a shared implementation, or a response that reaches another
// instance is rejected.
type MemoryRequestTracker struct {
	mu     sync.Mutex
	expiry time.Duration
	ids    expiringSet

	// Clock returns the current time, used for entry timestamps and expiry.
	// Defaults to time.Now. Set it to align the tracker with a fixed clock in
	// tests, or with the ServiceProvider's Clock.
	Clock func() time.Time

	// MaxEntries limits how many requests are remembered, because anyone can
	// start a login. It defaults to 100,000. When it is reached the oldest
	// request is forgotten, and a response to it is rejected.
	MaxEntries int
}

// NewMemoryRequestTracker creates a MemoryRequestTracker with the given expiry
// duration. Entries older than expiry are removed on subsequent calls. If expiry
// is zero, it is 10 minutes.
func NewMemoryRequestTracker(expiry time.Duration) *MemoryRequestTracker {
	return &MemoryRequestTracker{expiry: expiry}
}

// now returns the current time using the configured clock, or time.Now.
func (m *MemoryRequestTracker) now() time.Time {
	if m.Clock != nil {
		return m.Clock()
	}
	return time.Now()
}

// StoreRequest persists a request ID so it can be verified later.
func (m *MemoryRequestTracker) StoreRequest(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	expiry := m.expiry
	if expiry == 0 {
		expiry = defaultRequestExpiry
	}
	limit := m.MaxEntries
	if limit <= 0 {
		limit = defaultMaxTrackedRequests
	}

	now := m.now()
	m.ids.expire(now)
	m.ids.add(id, now.Add(expiry))
	for m.ids.len() > limit {
		m.ids.removeOldest()
	}
	return nil
}

// ConsumeRequest verifies that a request ID was previously stored and removes
// it. Returns a ValidationError wrapping ErrReplay if the ID is not recognized.
func (m *MemoryRequestTracker) ConsumeRequest(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ids.expire(m.now())
	if !m.ids.remove(id) {
		return &saml2.ValidationError{Reason: saml2.ErrReplay}
	}
	return nil
}
