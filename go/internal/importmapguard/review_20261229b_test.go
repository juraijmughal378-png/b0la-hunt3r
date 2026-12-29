package importmapguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass: an import map script with a
// src attribute is never processed (external import
// maps are unsupported; the inline JSON is skipped),
// and a base token inside <select> never re-roots a
// relative target.
func TestReview20261229bSrcMapAndSelectBaseInert(t *testing.T) {
	const home = "https://app.example.test/home"
	body := `<script type="importmap" src="/map.json">{"imports":{"vue":"http://cdn.example.test/vue.js"}}</script>`
	if entries := Analyze([]models.Exchange{page(home, body)}); len(entries) != 0 {
		t.Errorf("src importmap judged: %+v", entries)
	}
	entries := Analyze([]models.Exchange{page(home,
		`<select><base href="http://evil.example.test/"></select><script type="importmap">{"imports":{"vue":"./vue.js"}}</script>`)})
	if e, ok := verdicts(entries)[VerdictSameOriginTarget]; !ok || e.Loud {
		t.Errorf("base in select re-rooted target: %+v", entries)
	}
	for _, body := range []string{
		`<select><script type="importmap">{"imports":{"vue":"http://cdn.example.test/vue.js"}}</script></select>`,
		`<script type="importmap">{"imports":{"vue":"http://cdn.example.test/vue.js"}}</script>`,
	} {
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictHTTPTarget]; !ok || !e.Loud {
			t.Errorf("live importmap %q: %+v", body, entries)
		}
	}
}
