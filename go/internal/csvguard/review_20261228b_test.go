package csvguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: a comparison is the only operator
// in "=2>1" / "+2<>1" — no arithmetic operator is
// present, so digit-led comparisons slipped the formula
// test even though spreadsheets evaluate them.
func TestReviewComparisonOnlyFormulas(t *testing.T) {
	for _, cell := range []string{
		"=2>1", "=2<1", "=2<>1", "=2>=1", "=2<=1", "=2=2",
		"=+2>1", "=-2<1", "+2>1", "-2<>1",
	} {
		body := "name,note\nalice,\"" + cell + "\"\n"
		entries := Analyze([]models.Exchange{export("https://app.example.test/export.csv", body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells || !entries[0].Loud {
			t.Fatalf("cell %s entries = %+v", cell, entries)
		}
	}
	// Positive controls: plain numbers and leaderless
	// comparison text stay quiet.
	body := "item,note\nrefund,-5\ncredit,+5\ncount,=2\ntext,2>1\n"
	entries := Analyze([]models.Exchange{export("https://app.example.test/export.csv", body)})
	if len(entries) != 1 || entries[0].Verdict != VerdictExportNoFormula {
		t.Fatalf("control entries = %+v", entries)
	}
}
