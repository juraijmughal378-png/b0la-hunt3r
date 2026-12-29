package importmapguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: a breakout element pops foreign content so
// an import map after it is live; a relative target also
// resolves against the document base URL, so an http
// cross-origin <base> makes it a plaintext target.
func TestReview20261229BreakoutAndBaseTarget(t *testing.T) {
	const home = "https://app.example.test/home"
	imp := `<script type="importmap">{"imports":{"vue":"http://cdn.example.test/vue.js"}}</script>`
	for _, body := range []string{
		`<svg><p>` + imp,
		`<svg><font color="red">` + imp,
		`<svg><foreignObject>` + imp + `</foreignObject></svg>`,
	} {
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictHTTPTarget]; !ok || !e.Loud {
			t.Errorf("breakout importmap %q not judged: %+v", body, entries)
		}
	}
	rel := `<script type="importmap">{"imports":{"vue":"./vue.js"}}</script>`
	entries := Analyze([]models.Exchange{page(home,
		`<base href="http://evil.example.test/app/">`+rel)})
	if e, ok := verdicts(entries)[VerdictHTTPTarget]; !ok || !e.Loud {
		t.Errorf("base-retargeted importmap target not http: %+v", entries)
	}
	// Controls: foreign import map inert, relative target
	// with same-origin base quiet, ordinary http loud.
	if entries := Analyze([]models.Exchange{page(home, `<svg>`+imp+`</svg>`)}); len(entries) != 0 {
		t.Errorf("foreign importmap judged: %+v", entries)
	}
	entries = Analyze([]models.Exchange{page(home, `<base href="/app/">`+rel)})
	if e, ok := verdicts(entries)[VerdictSameOriginTarget]; !ok || e.Loud {
		t.Errorf("same-origin relative target: %+v", entries)
	}
	entries = Analyze([]models.Exchange{page(home, imp)})
	if e, ok := verdicts(entries)[VerdictHTTPTarget]; !ok || !e.Loud {
		t.Errorf("ordinary http target: %+v", entries)
	}
}
