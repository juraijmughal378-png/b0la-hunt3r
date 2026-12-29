package pathnorm

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane K: a trailing dot on a segment
// (/admin.) is stripped by Windows/IIS-style stacks and
// some frameworks before routing, while prefix rules see
// a different segment; the spelling carried no shape and
// canonical-refused evidence never promoted it.
func TestLaneKTrailingDotSegment20261229(t *testing.T) {
	es := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/admin.", Status: 200},
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/admin", Status: 403},
	})
	if len(es) != 1 || es[0].Verdict != VerdictVariantServedCanonicalRefused {
		t.Fatalf("trailing dot: got %v, want one %s entry", es, VerdictVariantServedCanonicalRefused)
	}
	if !strings.Contains(strings.Join(es[0].Shapes, ","), ShapeTrailingDot) {
		t.Errorf("trailing dot shapes: got %v, want %s", es[0].Shapes, ShapeTrailingDot)
	}
	if es[0].Template != "/admin" {
		t.Errorf("trailing dot template: got %q, want /admin", es[0].Template)
	}
	// Mid-path trailing dot canonicalises the same way.
	es = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/api./admin", Status: 200},
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/api/admin", Status: 403},
	})
	if len(es) != 1 || es[0].Verdict != VerdictVariantServedCanonicalRefused {
		t.Errorf("mid-path trailing dot: got %v, want %s", es, VerdictVariantServedCanonicalRefused)
	}
	// Positive controls: the canonical spelling alone and a
	// dotted filename segment are ordinary traffic.
	for _, u := range []string{
		"https://app.example.test/admin",
		"https://app.example.test/file.txt",
	} {
		es := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: u, Status: 200},
		})
		if len(es) != 0 {
			t.Errorf("url %s: got %v, want none", u, es)
		}
	}
}
