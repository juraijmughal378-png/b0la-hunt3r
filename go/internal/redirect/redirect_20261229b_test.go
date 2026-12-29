package redirect

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AF second pass: duplicate JSON keys.
// A first-wins stack redirects to the external first
// "next" copy even though a last-wins parse keeps only
// the relative second copy.
func TestLaneAFDuplicateJSONKeys20261229b(t *testing.T) {
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/login", Status: 302,
		RequestBody: `{"next":"https://evil.example/phish","next":"/dashboard"}`,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictExternalObserved {
		t.Errorf("duplicate next keys: got %v, want one %s entry", es, VerdictExternalObserved)
	}
	// Positive controls: duplicate relative copies stay
	// the safe shape, and the external-last order (already
	// caught by last-wins parsing) still counts.
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/login", Status: 302,
		RequestBody: `{"next":"/dashboard","next":"/settings"}`,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictRelativeOnly {
		t.Errorf("duplicate relative: got %v, want %s", es, VerdictRelativeOnly)
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/login", Status: 302,
		RequestBody: `{"next":"/dashboard","next":"https://evil.example/phish"}`,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictExternalObserved {
		t.Errorf("external last: got %v, want %s", es, VerdictExternalObserved)
	}
}
