package shareguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: aggregation must scope to one
// origin. Two origins sharing method/template/verdict
// pooled into one entry, mixing hits and identities
// across origins; a non-default port is another origin
// too. An empty identity label also landed in
// Identities as an empty string.
func TestReview28OriginScopedAggregation(t *testing.T) {
	got := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://one.example.test/x"),
		reviewEx("bob", "GET", "https://two.example.test/x"),
	})
	if len(got) != 2 {
		t.Fatalf("origins pooled: %+v", got)
	}
	for _, e := range got {
		if e.Hits != 1 || len(e.Identities) != 1 {
			t.Errorf("origin entry mixes hits/identities: %+v", e)
		}
	}
	got = Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://app.example.test/x"),
		reviewEx("bob", "GET", "https://app.example.test:8443/x"),
	})
	if len(got) != 2 {
		t.Errorf("non-default port pooled: %+v", got)
	}
	// Empty identity: no identity recorded, not [""].
	got = Analyze([]models.Exchange{
		reviewEx("", "GET", "https://app.example.test/x"),
	})
	if len(got) != 1 || len(got[0].Identities) != 0 {
		t.Errorf("empty identity recorded: %+v", got)
	}
	// Positive controls: the same origin spelled with
	// case, a trailing dot and the default port still
	// merges; http on a public host still loud, https
	// still quiet.
	got = Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://APP.example.test/x"),
		reviewEx("alice", "GET", "https://app.example.test.:443/x"),
	})
	if len(got) != 1 || got[0].Hits != 2 || got[0].Verdict != VerdictShare || got[0].Loud {
		t.Errorf("same-origin control split/loud: %+v", got)
	}
	got = Analyze([]models.Exchange{
		reviewEx("alice", "GET", "http://app.example.test/x"),
	})
	if len(got) != 1 || got[0].Verdict != VerdictInsecureContext || !got[0].Loud {
		t.Errorf("loud control: %+v", got)
	}
}
