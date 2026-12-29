package iframesandbox

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass: iframe/base tokens in
// "in select"/"in frameset" mode are ignored — the
// frame never loads and the base never re-roots.
func TestReview20261229bIframeBaseInSelectFramesetInert(t *testing.T) {
	const home = "https://app.example.test/home"
	for _, body := range []string{
		`<select><iframe src="https://widget.example.test/x"></iframe></select>`,
		`<frameset><iframe src="https://widget.example.test/x"></iframe></frameset>`,
	} {
		if entries := Analyze([]models.Exchange{page(home, body)}); len(entries) != 0 {
			t.Errorf("inert iframe %q judged: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{page(home,
		`<select><base href="https://evil.example.test/"></select><iframe src="/x"></iframe>`)})
	if e, ok := verdicts(entries)[VerdictSameOriginUnsandboxed]; !ok || e.Loud {
		t.Errorf("base in select re-rooted frame: %+v", entries)
	}
	for _, body := range []string{
		`<select></select><iframe src="https://widget.example.test/x"></iframe>`,
		`<base href="https://evil.example.test/"><iframe src="/x"></iframe>`,
		`<iframe src="https://widget.example.test/x"></iframe>`,
	} {
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictCrossOriginUnsandboxed]; !ok || !e.Loud {
			t.Errorf("live iframe %q: %+v", body, entries)
		}
	}
}
