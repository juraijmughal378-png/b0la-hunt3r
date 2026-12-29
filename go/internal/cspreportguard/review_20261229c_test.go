package cspreportguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass: a <table> start tag in "in
// select" mode pops the select, so the meta after it is
// a real element whose report-uri shape is inventoried.
func TestReview20261229cTablePopsSelect(t *testing.T) {
	const home = "https://app.example.test/home"
	meta := `<meta http-equiv="Content-Security-Policy" content="report-uri http://evil.example.test/r">`
	for _, body := range []string{
		`<select><table>` + meta,
		`<select><table></table>` + meta,
		meta,
	} {
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictHTTPEndpoint]; !ok || !e.Loud {
			t.Errorf("live meta %q: %+v", body, entries)
		}
	}
	if entries := Analyze([]models.Exchange{page(home, `<select>`+meta+`</select>`)}); len(entries) != 0 {
		t.Errorf("in-select meta control judged: %+v", entries)
	}
}
