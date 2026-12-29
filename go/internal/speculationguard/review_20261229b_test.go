package speculationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass: a base token inside
// <select> is ignored, so it cannot retarget a
// relative prerender cross-origin; a rules script
// inside <select> is still processed.
func TestReview20261229bBaseInSelectInert(t *testing.T) {
	const home = "https://app.example.test/home"
	entries := Analyze([]models.Exchange{page(home,
		`<select><base href="https://evil.example.test/"></select><script type="speculationrules">{"prerender":[{"urls":["/x"]}]}</script>`)})
	if e, ok := verdicts(entries)[VerdictSameOriginTarget]; !ok || e.Loud {
		t.Errorf("base in select retargeted rules: %+v", entries)
	}
	if _, ok := verdicts(entries)[VerdictCrossOriginPrerender]; ok {
		t.Errorf("base in select judged cross-origin: %+v", entries)
	}
	for _, body := range []string{
		`<select><script type="speculationrules">{"prerender":[{"urls":["https://evil.example.test/"]}]}</script></select>`,
		`<base href="https://evil.example.test/"><script type="speculationrules">{"prerender":[{"urls":["/x"]}]}</script>`,
		`<script type="speculationrules">{"prerender":[{"urls":["https://evil.example.test/"]}]}</script>`,
	} {
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictCrossOriginPrerender]; !ok || !e.Loud {
			t.Errorf("live rules %q: %+v", body, entries)
		}
	}
}
