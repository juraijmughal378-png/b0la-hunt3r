package relguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass: a <table> start tag in "in
// select" mode pops the select, so a preload link
// after it is a real element that fetches.
func TestReview20261229cTablePopsSelect(t *testing.T) {
	const home = "https://app.example.test/home"
	link := `<link rel="preload" as="script" href="http://cdn.example.test/x.js">`
	for _, body := range []string{
		`<select><table>` + link,
		`<select><table></table>` + link,
		link,
	} {
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictHTTPCodePreload]; !ok || !e.Loud {
			t.Errorf("live preload %q: %+v", body, entries)
		}
	}
	if entries := Analyze([]models.Exchange{page(home, `<select>`+link+`</select>`)}); len(entries) != 0 {
		t.Errorf("in-select link control judged: %+v", entries)
	}
}
