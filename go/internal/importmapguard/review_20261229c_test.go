package importmapguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass: an import-map script after a
// frameset ("after frameset" mode) is an ignored
// token, and a <textarea> in "in select" mode pops
// the select so a following base re-roots the map.
func TestReview20261229cAfterFramesetAndTextareaPopsSelect(t *testing.T) {
	const home = "https://app.example.test/home"
	rules := `<script type="importmap">{"imports":{"vue":"http://cdn.example.test/vue.js"}}</script>`
	if entries := Analyze([]models.Exchange{page(home,
		`<frameset></frameset>`+rules)}); len(entries) != 0 {
		t.Errorf("after-frameset importmap judged: %+v", entries)
	}
	for _, body := range []string{
		`<frameset>` + rules + `</frameset>`,
		`<select><textarea></textarea><base href="http://evil.example.test/">` +
			`<script type="importmap">{"imports":{"vue":"./vue.js"}}</script>`,
		rules,
	} {
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictHTTPTarget]; !ok || !e.Loud {
			t.Errorf("live importmap %q: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{page(home,
		`<select><base href="http://evil.example.test/"></select>`+
			`<script type="importmap">{"imports":{"vue":"./vue.js"}}</script>`)})
	if _, ok := verdicts(entries)[VerdictHTTPTarget]; ok {
		t.Errorf("in-select base control re-rooted map: %+v", entries)
	}
}
