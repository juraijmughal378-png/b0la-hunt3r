package pathnorm

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-7 review 2026-12-26: math-bold/circled spellings
// are lookalike variants of the plain route, and a
// math-bold identity twin is the same identity.
func TestReviewMathBoldVariantAndIdentity(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://h.test/admin", 403),
		ex("alice", "GET", "https://h.test/𝐚dmin", 200),
	})
	e := only(t, entries)
	if e.Verdict != VerdictVariantServedCanonicalRefused || !e.Loud ||
		e.Template != "/admin" || !hasShape(e, ShapeLookalikeChar) {
		t.Errorf("math-bold variant: %+v", e)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://h.test/admin", 403),
		ex("𝐚lice", "GET", "https://h.test//admin", 200),
	})
	e = only(t, entries)
	if e.Verdict != VerdictVariantServedCanonicalRefused {
		t.Errorf("math-bold identity twin: %+v", e)
	}
	// Positive control: plain canonical served emits nothing.
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://h.test/admin", 200)}); len(got) != 0 {
		t.Errorf("canonical control: %+v", got)
	}
}

func TestReviewLabelAndDetailHonesty(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("whsec_abc123secret", "GET", "https://h.test//admin", 200),
		ex("alice,bob", "GET", "https://h.test//admin", 200),
	})
	for _, e := range entries {
		if d := e.Detail(); strings.Contains(d, "whsec_abc123secret") ||
			strings.Contains(d, "alice,bob") {
			t.Errorf("label leak: %s", d)
		}
	}
	hand := Entry{Template: "/admin", Method: "GET",
		Verdict: VerdictVariantServed, Shapes: []string{ShapeDoubleSlash},
		Hits: -2, VariantHits: 1, CanonicalRefused: -1,
		Identities: []string{"alice"}, Statuses: []int{200}}
	if d := hand.Detail(); strings.Contains(d, "-2") || strings.Contains(d, "-1") {
		t.Errorf("hand-built Detail prints negative counts: %s", d)
	}
	hand.Hits, hand.VariantHits = 5, 2 // hits cannot exceed variant hits
	if d := hand.Detail(); strings.Contains(d, "5 served") {
		t.Errorf("hand-built Detail inflates hits: %s", d)
	}
}
