package speculationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass: a speculation-rules script
// after a frameset ("after frameset" mode) is an
// ignored token, and a <table> in "in select" mode
// pops the select so a following base retargets the
// rules.
func TestReview20261229cAfterFramesetAndTablePopsSelect(t *testing.T) {
	const home = "https://app.example.test/home"
	rules := `<script type="speculationrules">{"prerender":[{"urls":["https://evil.example.test/"]}]}</script>`
	if entries := Analyze([]models.Exchange{page(home,
		`<frameset></frameset>`+rules)}); len(entries) != 0 {
		t.Errorf("after-frameset rules judged: %+v", entries)
	}
	for _, body := range []string{
		`<frameset>` + rules + `</frameset>`,
		`<select><table><base href="https://evil.example.test/">` +
			`<script type="speculationrules">{"prerender":[{"urls":["/x"]}]}</script>`,
		rules,
	} {
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictCrossOriginPrerender]; !ok || !e.Loud {
			t.Errorf("live rules %q: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{page(home,
		`<select><base href="https://evil.example.test/"></select>`+
			`<script type="speculationrules">{"prerender":[{"urls":["/x"]}]}</script>`)})
	if _, ok := verdicts(entries)[VerdictCrossOriginPrerender]; ok {
		t.Errorf("in-select base control retargeted rules: %+v", entries)
	}
}
