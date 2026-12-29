package speculationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: relative_to:"ruleset" resolves list URLs
// against the ruleset (document) URL, ignoring the
// document base URL; only relative_to:"document" (the
// default) honours a cross-origin <base>.
func TestReview20261229RelativeToRulesetIgnoresBase(t *testing.T) {
	const home = "https://app.example.test/home"
	ruleset := `<base href="https://evil.example.test/">` +
		`<script type="speculationrules">{"prerender":[{"urls":["/x"],"relative_to":"ruleset"}]}</script>`
	entries := Analyze([]models.Exchange{page(home, ruleset)})
	if e, ok := verdicts(entries)[VerdictSameOriginTarget]; !ok || e.Loud {
		t.Errorf("ruleset-relative target not same-origin: %+v", entries)
	}
	if _, ok := verdicts(entries)[VerdictCrossOriginPrerender]; ok {
		t.Errorf("ruleset-relative target judged cross-origin: %+v", entries)
	}
	// Controls: document-relative and default targets
	// under the same base stay cross-origin loud;
	// ordinary cross-origin prerender still loud.
	for _, body := range []string{
		`<base href="https://evil.example.test/">` +
			`<script type="speculationrules">{"prerender":[{"urls":["/x"],"relative_to":"document"}]}</script>`,
		`<base href="https://evil.example.test/">` +
			`<script type="speculationrules">{"prerender":[{"urls":["/x"]}]}</script>`,
		`<script type="speculationrules">{"prerender":[{"urls":["https://evil.example.test/"]}]}</script>`,
	} {
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictCrossOriginPrerender]; !ok || !e.Loud {
			t.Errorf("cross-origin prerender %q: %+v", body, entries)
		}
	}
}
