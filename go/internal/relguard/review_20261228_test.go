package relguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 wave S: rel=prefetch/prerender
// fetch (prerender executes) the target document;
// over plain http from an https page that is the same
// plaintext-load signal as a code preload, and a
// cross-origin https target is hint inventory.
func TestReview20261228PrefetchPrerender(t *testing.T) {
	for _, rel := range []string{"prefetch", "prerender"} {
		entries := Analyze([]models.Exchange{
			reviewPage("alice", "GET", "https://app.example.test/x",
				`<link rel="`+rel+`" href="http://cdn.example.test/next">`),
		})
		found := false
		for _, e := range entries {
			if e.Loud {
				found = true
			}
		}
		if !found {
			t.Errorf("rel=%s http not loud: %+v", rel, entries)
		}
		entries = Analyze([]models.Exchange{
			reviewPage("alice", "GET", "https://app.example.test/x",
				`<link rel="`+rel+`" href="https://cdn.example.test/next">`),
		})
		if len(entries) == 0 {
			t.Errorf("rel=%s https cross-origin not inventoried", rel)
		}
		for _, e := range entries {
			if e.Loud {
				t.Errorf("rel=%s https loud: %+v", rel, entries)
			}
		}
	}
	// Positive control: modulepreload http still loud;
	// same-origin prefetch stays uninventoried.
	entries := Analyze([]models.Exchange{
		reviewPage("alice", "GET", "https://app.example.test/x",
			`<link rel="modulepreload" href="http://cdn.example.test/mod.js">`),
	})
	if len(entries) == 0 || !entries[0].Loud {
		t.Fatalf("positive control lost: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		reviewPage("alice", "GET", "https://app.example.test/x",
			`<link rel="prefetch" href="/next">`),
	})
	if len(entries) != 0 {
		t.Fatalf("same-origin prefetch inventoried: %+v", entries)
	}
}
