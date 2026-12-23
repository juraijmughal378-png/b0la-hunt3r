package hostinject

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AF (2026-12-23): identity-label redaction and
// empty-userinfo shape.

func TestLaneAFIdentityLabelRedaction(t *testing.T) {
	secret := "s" + "k-live-EXAMPLESECRETVALUE0123456789"
	for _, label := range []string{secret, "victim@example.test", strings.Repeat("b", 500)} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: label, Method: "GET",
			URL: "https://app.example.test/reset?host=evil.example.test", Status: 200,
		}})
		if len(entries) != 1 {
			t.Fatalf("label %q: %+v", label, entries)
		}
		joined := strings.Join(entries[0].Identities, ",")
		if strings.Contains(joined, secret) || strings.Contains(entries[0].Detail(), secret) ||
			strings.Contains(joined, "victim@example.test") {
			t.Fatalf("identity leaked: %v", entries[0].Identities)
		}
		for _, id := range entries[0].Identities {
			if len([]rune(id)) > 80 {
				t.Fatalf("identity unbounded: %d runes", len([]rune(id)))
			}
		}
	}
}

func TestLaneAFEmptyUserinfoNotAShape(t *testing.T) {
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://@app.example.test/reset", Status: 200,
	}})
	if len(entries) != 0 {
		t.Fatalf("empty userinfo flagged: %+v", entries)
	}
	// Username, or password alone, is still the shape —
	// and neither value is recorded.
	for _, raw := range []string{
		"https://user@app.example.test/reset",
		"https://:EXAMPLEPASS@app.example.test/reset",
	} {
		entries = Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", URL: raw, Status: 200,
		}})
		if len(entries) != 1 || entries[0].Verdict != VerdictUserinfoURLServed {
			t.Fatalf("%s: %+v", raw, entries)
		}
		if strings.Contains(entries[0].Detail(), "EXAMPLEPASS") ||
			strings.Contains(entries[0].Endpoint, "user@") {
			t.Fatalf("userinfo value leaked: %+v", entries[0])
		}
	}
}
