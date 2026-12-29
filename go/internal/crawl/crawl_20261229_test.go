package crawl

import (
	"sync/atomic"
	"testing"
)

// 2026-12-29 lane B: the seed gate refused _method tunnels but
// not the other override parameter spellings mutation treats as
// tunnels, so a discovered method_override=DELETE link was
// visited as every identity by the plain-GET crawl.
func TestLaneB20261229SeedTunnelSpellingsRefused(t *testing.T) {
	var hits atomic.Int64
	c, base := reviewCrawler(t, &hits)
	seeds := []string{
		base + "/api/notes/1?method_override=DELETE",
		base + "/api/notes/1?http_method_override=PUT",
		base + "/api/notes/1?x_http_method_override=DELETE",
		base + "/api/notes/1?method=DELETE",
		base + "/api/notes/1;method_override=PATCH",
	}
	for _, seed := range seeds {
		if _, err := c.Record("alice", []string{seed}); err == nil {
			t.Errorf("tunnel seed %s crawled, want refusal", seed)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("tunnel seeds sent %d requests, want 0", hits.Load())
	}
	// Positive controls: safe / non-verb spellings still crawl.
	for _, seed := range []string{
		base + "/api/notes/1?method_override=GET",
		base + "/api/notes/1?method=listNotes",
	} {
		if _, err := c.Record("alice", []string{seed}); err != nil {
			t.Errorf("benign seed %s refused: %v", seed, err)
		}
	}
	if hits.Load() != 2 {
		t.Fatalf("benign seeds sent %d requests, want 2", hits.Load())
	}
}
