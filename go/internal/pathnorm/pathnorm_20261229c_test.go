package pathnorm

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AX third pass: host/segment folding.
// An ideographic or halfwidth dot trailing a segment
// (/admin\u3002, /admin\uff61) is the trailing-dot
// spelling some stacks strip, exactly like the
// fullwidth dot already folded; it inventoried nothing,
// so the refused canonical twin never paired.
func TestLaneAXIdeographicTrailingDot20261229c(t *testing.T) {
	for _, path := range []string{"/admin\u3002", "/admin\uff61"} {
		es := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET",
				URL: "https://app.example.test/admin", Status: 403},
			{IdentityLabel: "alice", Method: "GET",
				URL: "https://app.example.test" + path, Status: 200},
		})
		found := false
		for _, e := range es {
			if e.Verdict == VerdictVariantServedCanonicalRefused && e.Loud {
				found = true
			}
		}
		if !found {
			t.Errorf("path %s: got %v, want loud %s", path, es, VerdictVariantServedCanonicalRefused)
		}
	}
	// Positive controls: the ideographic-dot spelling of
	// a different route does not borrow the refusal, and
	// the plain trailing dot still counts.
	es := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/admin", Status: 403},
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/other\u3002", Status: 200},
	})
	for _, e := range es {
		if e.Verdict == VerdictVariantServedCanonicalRefused {
			t.Errorf("different route: got %v, want no %s", es, VerdictVariantServedCanonicalRefused)
		}
	}
}
