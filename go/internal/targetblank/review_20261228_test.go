package targetblank

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// The same path/method/verdict on two origins is two signals:
// pooling them inflates one entry's hits and merges identities
// across origins (sibling guards scope aggregation to one origin).
func TestReview20261228OriginsDoNotPool(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewPage("alice", "GET", "https://a.example.test/x", reviewBody),
		reviewPage("bob", "GET", "https://b.example.test/x", reviewBody),
		reviewPage("carol", "GET", "http://a.example.test/x", reviewBody),
	})
	if len(entries) != 3 {
		t.Fatalf("origins pooled: %+v", entries)
	}
	for _, e := range entries {
		if e.Hits != 1 || len(e.Identities) != 1 || !e.Loud ||
			e.Verdict != VerdictCrossOriginNoRel {
			t.Fatalf("pooled entry: %+v", entries)
		}
	}
}

// Positive controls: spellings of one origin (explicit default
// port, punycode/unicode host) still aggregate as one loud entry,
// and a protected link stays quiet.
func TestReview20261228PositiveControls(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewPage("alice", "GET", "https://app.example.test/x", reviewBody),
		reviewPage("alice", "GET", "https://app.example.test:443/x", reviewBody),
		reviewPage("alice", "GET", "https://münchen.example.test/x", reviewBody),
		reviewPage("alice", "GET", "https://xn--mnchen-3ya.example.test/x", reviewBody),
	})
	if len(entries) != 2 {
		t.Fatalf("one-origin spellings split: %+v", entries)
	}
	for _, e := range entries {
		if e.Hits != 2 || !e.Loud {
			t.Fatalf("one-origin spellings split: %+v", entries)
		}
	}
	quiet := Analyze([]models.Exchange{
		reviewPage("alice", "GET", "https://app.example.test/x",
			`<a href="https://evil.example.test/x" target="_blank" rel="noopener">x</a>`),
	})
	if len(quiet) != 1 || quiet[0].Verdict != VerdictProtected || quiet[0].Loud {
		t.Fatalf("quiet control: %+v", quiet)
	}
}
