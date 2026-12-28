package searchfilter

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave Z (2026-12-28): the origin key kept the raw
// port string, so one origin spelled with its default
// port (or a leading-zero port) split into separate
// entries with split hit counts, unlike raceguard's
// canonical authority.
func TestReview20261228DefaultPortSameOrigin(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://h.test/search?q=*", 200),
		ex("alice", "GET", "https://h.test:443/search?q=*", 200),
		ex("alice", "GET", "https://h.test:0443/search?q=*", 200),
	})
	endpoints, wildcards := 0, 0
	for _, e := range entries {
		switch e.Verdict {
		case VerdictEndpoint:
			endpoints++
			if e.Hits != 3 {
				t.Fatalf("default-port spellings split hits: %+v", entries)
			}
		case VerdictWildcard:
			wildcards++
			if e.Hits != 3 {
				t.Fatalf("default-port spellings split wildcard hits: %+v", entries)
			}
		}
	}
	if endpoints != 1 || wildcards != 1 {
		t.Fatalf("want one aggregated origin, got %+v", entries)
	}
	// Positive controls: a non-default port and the
	// other scheme are genuinely different origins and
	// stay separate; http's own default port folds.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://h.test/search?q=x", 200),
		ex("alice", "GET", "https://h.test:8443/search?q=x", 200),
		ex("alice", "GET", "http://h.test/search?q=x", 200),
		ex("alice", "GET", "http://h.test:80/search?q=x", 200),
	})
	endpoints = 0
	for _, e := range entries {
		if e.Verdict == VerdictEndpoint {
			endpoints++
		}
	}
	if endpoints != 3 {
		t.Fatalf("want 3 origins (https, https:8443, http), got %+v", entries)
	}
}
