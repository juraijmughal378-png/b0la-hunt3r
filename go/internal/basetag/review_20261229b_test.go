package basetag

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass: "in frameset" (and after a
// frameset) ignores a base token — it never becomes
// the document base.
func TestReview20261229bBaseInFramesetInert(t *testing.T) {
	const home = "https://app.example.test/home"
	for _, body := range []string{
		`<frameset><base href="https://evil.example.test/"></frameset>`,
		`<frameset></frameset><base href="https://evil.example.test/">`,
	} {
		if entries := Analyze([]models.Exchange{page(home, body)}); len(entries) != 0 {
			t.Errorf("inert base %q judged: %+v", body, entries)
		}
	}
	for _, body := range []string{
		`<base href="https://evil.example.test/"><frameset></frameset>`,
		`<base href="https://evil.example.test/">`,
	} {
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictCrossOriginBase]; !ok || !e.Loud {
			t.Errorf("live base %q: %+v", body, entries)
		}
	}
}
