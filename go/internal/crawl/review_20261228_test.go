package crawl

import (
	"sync/atomic"
	"testing"
)

// Review 2026-12-28 adversarial wave B: replay refuses a
// recorded request carrying credential material in the URL
// (the owner's api_key replayed as the other identity), but
// a crawl seed carrying the same credential was visited as
// every identity — the seed's credential, not each
// identity's own session, decided whose data came back,
// while the exchanges were labelled per identity.
func TestReview20261228SeedCredentialCarrierRefused(t *testing.T) {
	var hits atomic.Int64
	c, base := reviewCrawler(t, &hits)
	seeds := []string{
		base + "/api/notes/1?api_key=owner-secret-123",
		base + "/api/notes/1?auth_token=owner-secret-123",
		base + "/api/notes/1;jsessionid=owner-secret-123",
	}
	for _, seed := range seeds {
		if _, err := c.Record("alice", []string{seed}); err == nil {
			t.Errorf("credential seed %s crawled, want refusal", seed)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("credential seeds sent %d requests, want 0", hits.Load())
	}
	// Positive control: an ordinary seed still crawls.
	if _, err := c.Record("alice", []string{base + "/api/notes/1?page=2"}); err != nil {
		t.Errorf("benign seed refused: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("benign seed sent %d requests, want 1", hits.Load())
	}
}
