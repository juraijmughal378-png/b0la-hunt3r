package csvguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: DDE payloads behind a +/-/@ leader
// ("+cmd|' calc'!A0") carry a pipe, not an arithmetic
// operator, and slipped the formula test.
func TestReviewDDEPipeBehindSignLeaders(t *testing.T) {
	for _, cell := range []string{"+cmd|' calc'!A0", "-cmd|' calc'!A0", "@cmd|' calc'!A0"} {
		body := "name,note\nalice,\"" + cell + "\"\n"
		entries := Analyze([]models.Exchange{export("https://app.example.test/export.csv", body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells || !entries[0].Loud {
			t.Fatalf("cell %s entries = %+v", cell, entries)
		}
	}
	// Positive controls: signed numbers and plain mentions
	// stay quiet.
	body := "item,note\nrefund,-5\ncredit,+5\nmention,@alice\n"
	entries := Analyze([]models.Exchange{export("https://app.example.test/export.csv", body)})
	if len(entries) != 1 || entries[0].Verdict != VerdictExportNoFormula {
		t.Fatalf("control entries = %+v", entries)
	}
}
