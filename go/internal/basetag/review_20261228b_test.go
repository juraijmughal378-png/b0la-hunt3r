package basetag

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 second pass: in the "in select"
// insertion mode a <base> token is a parse error and
// ignored — it neither re-roots the page nor wins over
// a later real base.
func TestReviewBaseInsideSelectIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<select><option>x</option><base href="https://evil.example.test/"></select><base href="/app/">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginBase || entries[0].Loud {
		t.Fatalf("in-select base entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<select><base href="https://evil.example.test/"></select>`),
	})
	if len(entries) != 0 {
		t.Fatalf("lone in-select base entries = %+v", entries)
	}
	// Positive controls: a base after the select closes
	// still counts — including when a nested <select>
	// start tag closes it, or an <input> pops it.
	for _, body := range []string{
		`<select></select><base href="https://evil.example.test/">`,
		`<select><select><base href="https://evil.example.test/">`,
		`<select><input><base href="https://evil.example.test/">`,
		`<select><plaintext></select><base href="https://evil.example.test/">`,
		`<select><svg></select><base href="https://evil.example.test/">`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/page", body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginBase || !entries[0].Loud {
			t.Fatalf("control body %s entries = %+v", body, entries)
		}
	}
}
