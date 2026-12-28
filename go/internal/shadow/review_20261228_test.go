package shadow

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: mathematical/circled disguised letters
// fold like the fullwidth/confusable spellings already
// handled, so a disguised method matches the declared
// operation instead of fabricating a shadow route beside a
// zombie, and a disguised identity aggregates with the
// plain one.
func TestReview20261228DisguisedMethodMatchesDeclared(t *testing.T) {
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		// Mathematical bold GET, circled GET.
		ex("alice", "\U0001d406\U0001d404\U0001d413", "https://lab/api/documents/9", 200),
		ex("alice", "ⒼⒺⓉ", "https://lab/api/documents/9", 200),
	})
	if len(report.Shadow) != 0 || report.MatchedExchanges != 2 {
		t.Fatalf("disguised GET fabricated drift: %+v", report)
	}
}

func TestReview20261228DisguisedIdentityAggregates(t *testing.T) {
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("alice", "GET", "https://lab/api/admin", 200),
		// Mathematical bold alice.
		ex("\U0001d41a\U0001d425\U0001d422\U0001d41c\U0001d41e",
			"GET", "https://lab/api/admin", 200),
		ex("bob", "GET", "https://lab/api/admin", 200),
	})
	if len(report.Shadow) != 1 {
		t.Fatalf("shadow = %+v", report.Shadow)
	}
	ids := report.Shadow[0].Identities
	if len(ids) != 2 || ids[0] != "alice" || ids[1] != "bob" {
		t.Fatalf("identities = %v, want [alice bob]", ids)
	}
}

// Positive controls: a genuinely different method stays a
// shadow route, and a mathematical-digit ID segment still
// collapses to {id} rather than printing the value.
func TestReview20261228DisguisedFoldControls(t *testing.T) {
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("alice", "GET2", "https://lab/api/documents/9", 200),
		ex("alice", "GET", "https://lab/api/admin/users/\U0001d7cf\U0001d7d0\U0001d7d1", 200),
	})
	if len(report.Shadow) != 2 {
		t.Fatalf("shadow = %+v", report.Shadow)
	}
	for _, route := range report.Shadow {
		if route.Template == "/api/admin/users/{id}" && !route.HasObjectID {
			t.Fatalf("math-digit ID not folded: %+v", route)
		}
	}
}
