package relguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b wave AZ: preload as=fetch /
// document / embed / object over http substitutes
// data or a document in plaintext, like code preload.
func TestReview20261228bPreloadAsKinds(t *testing.T) {
	for _, as := range []string{"fetch", "document", "embed", "object"} {
		entries := Analyze([]models.Exchange{
			reviewPage("alice", "GET", "https://app.example.test/x",
				`<link rel="preload" as="`+as+`" href="http://cdn.example.test/res">`),
		})
		found := false
		for _, e := range entries {
			if e.Loud {
				found = true
			}
		}
		if !found {
			t.Errorf("as=%s http preload not loud: %+v", as, entries)
		}
	}
	// Positive control: script preload still loud;
	// image preload http stays quiet inventory.
	entries := Analyze([]models.Exchange{
		reviewPage("alice", "GET", "https://app.example.test/x",
			`<link rel="preload" as="script" href="http://cdn.example.test/app.js">`),
	})
	if len(entries) == 0 || !entries[0].Loud {
		t.Fatalf("positive control lost: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		reviewPage("alice", "GET", "https://app.example.test/x",
			`<link rel="preload" as="image" href="http://cdn.example.test/pic.png">`),
	})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("image preload loud: %+v", entries)
		}
	}
}
