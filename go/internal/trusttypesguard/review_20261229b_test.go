package trusttypesguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass: a meta token inside <select>
// in the head is ignored by the tree builder; it must
// neither flag a wildcard nor suppress the absent
// verdict.
func TestReview20261229bMetaInSelectInert(t *testing.T) {
	meta := `<meta http-equiv="Content-Security-Policy" content="trusted-types *">`
	ct := []models.HeaderRecord{{Name: "content-type", Present: true, Value: "text/html"}}
	ex := page("https://app.example.test/home",
		`<html><head><select>`+meta+`</select></head><body>x</body></html>`)
	ex.ResponseHeaders = ct
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictAbsentOnHTML {
		t.Errorf("in-select meta: %+v", entries)
	}
	// Control: ordinary head meta still loud.
	entries = Analyze([]models.Exchange{metaPage("trusted-types *")})
	if e, ok := verdicts(entries)[VerdictWildcardPolicy]; !ok || !e.Loud {
		t.Errorf("ordinary head meta: %+v", entries)
	}
}
