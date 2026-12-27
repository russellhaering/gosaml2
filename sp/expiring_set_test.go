package sp

import (
	"context"
	"fmt"
	"math/rand"
	"testing"
	"time"

	saml2 "github.com/russellhaering/gosaml2/v2"
	"github.com/russellhaering/gosaml2/v2/internal/testutil/require"
	"github.com/russellhaering/gosaml2/v2/types"
)

// TestExpiringSetMatchesMap compares random operations with a plain map.
func TestExpiringSetMatchesMap(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	var s expiringSet
	want := map[string]time.Time{}
	now := time.Unix(0, 0)
	for i := 0; i < 50_000; i++ {
		id := fmt.Sprint(rnd.Intn(200))
		switch rnd.Intn(4) {
		case 0, 1:
			at := now.Add(time.Duration(rnd.Intn(100)) * time.Second)
			s.add(id, at)
			want[id] = at
		case 2:
			_, ok := want[id]
			require.Equal(t, ok, s.remove(id))
			delete(want, id)
		case 3:
			now = now.Add(time.Duration(rnd.Intn(5)) * time.Second)
			s.expire(now)
			for k, at := range want {
				if at.Before(now) {
					delete(want, k)
				}
			}
		}
		require.Equal(t, len(want), s.len())
		require.Equal(t, len(want), len(s.queue))
		_, ok := want[id]
		require.Equal(t, ok, s.contains(id))
	}
}

func TestMemoryRequestTrackerLimitForgetsOldest(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	m := NewMemoryRequestTracker(time.Hour)
	m.MaxEntries = 3
	m.Clock = func() time.Time { now = now.Add(time.Second); return now }
	for i := 0; i < 5; i++ {
		require.NoError(t, m.StoreRequest(ctx, fmt.Sprint(i)))
	}
	require.Equal(t, 3, m.ids.len())
	require.ErrorIs(t, m.ConsumeRequest(ctx, "1"), saml2.ErrReplay)
	require.NoError(t, m.ConsumeRequest(ctx, "2"))
	require.NoError(t, m.ConsumeRequest(ctx, "4"))
}

func TestMemoryStoresZeroValue(t *testing.T) {
	ctx := context.Background()
	var m MemoryRequestTracker
	require.ErrorIs(t, m.ConsumeRequest(ctx, "a"), saml2.ErrReplay)
	require.NoError(t, m.StoreRequest(ctx, "a"))
	require.NoError(t, m.ConsumeRequest(ctx, "a"))
	require.ErrorIs(t, m.ConsumeRequest(ctx, "a"), saml2.ErrReplay)

	var c MemoryAssertionReplayCache
	require.NoError(t, c.ConsumeAssertion(ctx, "a", time.Now().Add(time.Hour)))
	require.ErrorIs(t, c.ConsumeAssertion(ctx, "a", time.Now().Add(time.Hour)), saml2.ErrReplay)
}

// TestLatestBearerExpiry checks that retention covers every confirmation that
// could still be used to replay the assertion.
func TestLatestBearerExpiry(t *testing.T) {
	sc := func(method, at string) types.SubjectConfirmation {
		return types.SubjectConfirmation{Method: method, SubjectConfirmationData: &types.SubjectConfirmationData{NotOnOrAfter: at}}
	}
	got := latestBearerExpiry(&types.Subject{SubjectConfirmations: []types.SubjectConfirmation{
		sc(SubjMethodBearer, "2026-01-01T00:05:00Z"),
		sc(SubjMethodBearer, "2026-01-01T00:10:00Z"),
		sc("urn:oasis:names:tc:SAML:2.0:cm:sender-vouches", "2027-01-01T00:00:00Z"),
	}})
	require.Equal(t, "2026-01-01T00:10:00Z", got.Format(time.RFC3339))
}

func BenchmarkMemoryRequestTrackerFull(b *testing.B) {
	m := NewMemoryRequestTracker(time.Hour)
	for i := 0; i < defaultMaxTrackedRequests; i++ {
		_ = m.StoreRequest(context.Background(), fmt.Sprint("fill", i))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.StoreRequest(context.Background(), fmt.Sprint(i))
	}
}
