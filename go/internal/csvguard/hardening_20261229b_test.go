package csvguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Second pass 2026-12-29: the legacy DDE pipe form
// =|5+5|... is a formula cell in spreadsheet apps,
// exactly as the =cmd|'...'!A0 form already counted.
// A lone pipe with no closing pipe is plain text.
func TestHardening20261229bDDEPipeFormula(t *testing.T) {
	for _, cell := range []string{"=|5+5|", "=|5+5|!A0", "+|5+5|", "-|5+5|"} {
		body := "name,note\nalice,\"" + cell + "\"\n"
		entries := Analyze([]models.Exchange{
			export("https://app.example.test/reports/export.csv", body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells || !entries[0].Loud {
			t.Errorf("cell %q entries = %+v", cell, entries)
		}
	}
	for _, cell := range []string{"=|hello", "=|", "a|b|c"} {
		body := "name,note\nalice,\"" + cell + "\"\n"
		entries := Analyze([]models.Exchange{
			export("https://app.example.test/reports/export.csv", body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictExportNoFormula {
			t.Errorf("control cell %q entries = %+v", cell, entries)
		}
	}
}
