package basetag

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass: a <table> start tag in "in
// select" mode pops the select, so a base after it is
// a real (foster-parented) element and re-roots the
// document.
func TestReview20261229cTablePopsSelect(t *testing.T) {
	const home = "https://app.example.test/home"
	base := `<base href="https://evil.example.test/">`
	for _, body := range []string{
		`<select><table>` + base,
		`<select><table></table>` + base,
		base,
	} {
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictCrossOriginBase]; !ok || !e.Loud {
			t.Errorf("live base %q: %+v", body, entries)
		}
	}
	if entries := Analyze([]models.Exchange{page(home, `<select>`+base+`</select>`)}); len(entries) != 0 {
		t.Errorf("in-select base control judged: %+v", entries)
	}
}
