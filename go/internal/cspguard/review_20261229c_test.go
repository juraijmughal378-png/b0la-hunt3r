package cspguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass: a <table> start tag in "in
// select" insertion mode pops the select element and is
// reprocessed, so a meta after it is a real (foster-
// parented) element that delivers its policy; it must
// not read as missing.
func TestReview20261229cTablePopsSelect(t *testing.T) {
	meta := `<meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'">`
	ct := []models.HeaderRecord{{Name: "content-type", Present: true, Value: "text/html"}}
	for _, body := range []string{
		`<select><table>` + meta,
		`<select><table></table>` + meta,
		meta,
	} {
		entries := Analyze([]models.Exchange{htmlPage(ct, body)})
		if e, ok := verdicts(entries)[VerdictScriptUnsafeInline]; !ok || !e.Loud {
			t.Errorf("live meta %q: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{htmlPage(ct, `<select>`+meta+`</select>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML || !entries[0].Loud {
		t.Errorf("in-select meta control: %+v", entries)
	}
}
