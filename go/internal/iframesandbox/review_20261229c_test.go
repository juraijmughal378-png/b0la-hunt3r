package iframesandbox

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass: a <table> start tag in "in
// select" mode pops the select, so an iframe (or a
// base re-rooting one) after it is a real element.
func TestReview20261229cTablePopsSelect(t *testing.T) {
	const home = "https://app.example.test/home"
	frame := `<iframe src="https://widget.example.test/x"></iframe>`
	for _, body := range []string{
		`<select><table>` + frame,
		`<select><table></table>` + frame,
		`<select><table><base href="https://evil.example.test/"></table><iframe src="/x"></iframe>`,
		frame,
	} {
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictCrossOriginUnsandboxed]; !ok || !e.Loud {
			t.Errorf("live iframe %q: %+v", body, entries)
		}
	}
	if entries := Analyze([]models.Exchange{page(home, `<select>`+frame+`</select>`)}); len(entries) != 0 {
		t.Errorf("in-select iframe control judged: %+v", entries)
	}
}
