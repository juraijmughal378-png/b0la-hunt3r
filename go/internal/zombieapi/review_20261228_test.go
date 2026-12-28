package zombieapi

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave K (2026-12-28): a non-prod marker as a middle
// hyphen component (api-staging-eu) was missed — only
// prefix/suffix affixes counted, though the middle
// spelling is the common real-world one.
func TestReview20261228MiddleHyphenNonProdMarker(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api-staging-eu.example.test/users", 200, `{}`),
		ex("alice", "GET", "https://api.example.test/users", 200, `{}`),
	})
	found := false
	for _, e := range entries {
		if e.Verdict == VerdictNonProdHost {
			found = true
		}
	}
	if !found {
		t.Fatalf("api-staging-eu must read non-prod: %+v", entries)
	}
	// Positive control: a lookalike word carrying the
	// marker letters inside a component stays prod.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api-contest-eu.example.test/users", 200, `{}`),
		ex("alice", "GET", "https://api.example.test/users", 200, `{}`),
	})
	for _, e := range entries {
		if e.Verdict == VerdictNonProdHost {
			t.Fatalf("contest must not read as test: %+v", entries)
		}
	}
}
