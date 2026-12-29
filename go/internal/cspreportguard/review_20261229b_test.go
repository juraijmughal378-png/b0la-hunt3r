package cspreportguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass: a meta token in "in select" /
// "in frameset" insertion mode is ignored — no element,
// no policy shape to inventory.
func TestReview20261229bMetaInSelectFramesetInert(t *testing.T) {
	const home = "https://app.example.test/home"
	meta := `<meta http-equiv="Content-Security-Policy" content="report-uri http://evil.example.test/r">`
	for _, body := range []string{
		`<select>` + meta + `</select>`,
		`<frameset>` + meta + `</frameset>`,
	} {
		if entries := Analyze([]models.Exchange{page(home, body)}); len(entries) != 0 {
			t.Errorf("inert meta %q judged: %+v", body, entries)
		}
	}
	for _, body := range []string{`<select></select>` + meta, meta} {
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictHTTPEndpoint]; !ok || !e.Loud {
			t.Errorf("live meta %q: %+v", body, entries)
		}
	}
}
