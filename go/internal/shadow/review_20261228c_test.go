package shadow

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28c: squared, negative-circled and
// regional-indicator disguised letters fold like the
// circled/mathematical spellings already handled, so a
// disguised method matches the declared operation
// instead of fabricating a shadow route beside a zombie,
// and a disguised identity aggregates with the plain one.
func TestReview20261228cSquaredMethodMatchesDeclared(t *testing.T) {
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		// Squared GET, negative-circled GET,
		// regional-indicator GET.
		ex("alice", "\U0001f136\U0001f134\U0001f143", "https://lab/api/documents/9", 200),
		ex("alice", "\U0001f156\U0001f154\U0001f163", "https://lab/api/documents/9", 200),
		ex("alice", "\U0001f1ec\U0001f1ea\U0001f1f9", "https://lab/api/documents/9", 200),
	})
	if len(report.Shadow) != 0 || report.MatchedExchanges != 3 {
		t.Fatalf("squared GET fabricated drift: %+v", report)
	}
}

func TestReview20261228cSquaredIdentityAggregates(t *testing.T) {
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("ALICE", "GET", "https://lab/api/admin", 200),
		// Negative-squared ALICE.
		ex("\U0001f170\U0001f17b\U0001f178\U0001f172\U0001f174",
			"GET", "https://lab/api/admin", 200),
		ex("bob", "GET", "https://lab/api/admin", 200),
	})
	if len(report.Shadow) != 1 {
		t.Fatalf("shadow = %+v", report.Shadow)
	}
	ids := report.Shadow[0].Identities
	if len(ids) != 2 || ids[0] != "ALICE" || ids[1] != "bob" {
		t.Fatalf("identities = %v, want [ALICE bob]", ids)
	}
}

// Positive controls: a genuinely different method stays a
// shadow route, and a dingbat-digit ID segment still
// collapses to {id} rather than printing the value.
func TestReview20261228cSquaredFoldControls(t *testing.T) {
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("alice", "\U0001f136\U0001f134\U0001f1432", "https://lab/api/documents/9", 200),
		ex("alice", "GET", "https://lab/api/admin/users/\u278a\u278b\u278c", 200),
	})
	if len(report.Shadow) != 2 {
		t.Fatalf("shadow = %+v", report.Shadow)
	}
	for _, route := range report.Shadow {
		if route.Template == "/api/admin/users/{id}" && !route.HasObjectID {
			t.Fatalf("dingbat-digit ID not folded: %+v", route)
		}
	}
}
