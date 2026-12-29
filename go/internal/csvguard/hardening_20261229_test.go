package csvguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-29: a formula whose first operand is
// an absolute reference ($A$1) or a bracketed external
// reference ([Book1]Sheet1!A1) and which then continues
// with an operator slipped the formula test: the bare
// reference checks require the reference to be the whole
// cell, and the operator-expression check required an
// alphanumeric/'(' first character, which '$' and '['
// are not. Spreadsheets evaluate all of these.
func TestHardening20261229RefLedFormulas(t *testing.T) {
	for _, cell := range []string{
		"=$A$1+B1", "+$A$1+B1", "-$A$1+B1", "=+$A$1+B1",
		"=@$A$1+B1", "@$A$1+B1",
		"=[Book1]Sheet1!A1+B1", "+[Book1]Sheet1!A1+B1",
		"=$A1:B2+C1",
	} {
		body := "name,note\nalice,\"" + cell + "\"\n"
		entries := Analyze([]models.Exchange{
			export("https://app.example.test/export.csv", body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells ||
			!entries[0].Loud {
			t.Errorf("cell %s entries = %+v, want loud formula cells",
				cell, entries)
		}
	}
	// Positive controls: known-bad shapes stay flagged and
	// benign $- / bracket-led text stays quiet.
	body := "item,note\n" +
		"a,=$A$1\n" + // bare absolute reference: already flagged
		"b,=2+5\n" + // plain formula: already flagged
		"c,=[Book1]Sheet1!A1\n" // bare external reference: flagged
	entries := Analyze([]models.Exchange{
		export("https://app.example.test/export.csv", body)})
	if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells ||
		entries[0].Hits != 3 {
		t.Fatalf("known-bad control entries = %+v", entries)
	}
	body = "item,note\n" +
		"refund,-$5\n" + // currency amount, not a reference
		"price,=$5+5\n" + // $5 is not a cell reference
		"draft,\"=[draft]+notes\"\n" + // bracketed word, no sheet ref
		"count,=2\n" +
		"name,+alice\n"
	entries = Analyze([]models.Exchange{
		export("https://app.example.test/export.csv", body)})
	if len(entries) != 1 || entries[0].Verdict != VerdictExportNoFormula {
		t.Fatalf("benign control entries = %+v", entries)
	}
}
