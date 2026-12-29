package webmanifest

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29c: <link:foo> / <base.foo> are unknown
// elements (the tag name runs to whitespace, "/" or
// ">"), so they fetch no manifest and retarget nothing.
// The plain spellings still inventory.
func TestReview20261229cTagNameContinuation(t *testing.T) {
	for _, body := range []string{
		`<link:foo rel="manifest" href="https://evil.example.test/m.json">`,
		`<link.foo rel="manifest" href="https://evil.example.test/m.json">`,
	} {
		if got := Analyze([]models.Exchange{page("https://app.example.test/page", body)}); len(got) != 0 {
			t.Errorf("unknown element flagged %q: %+v", body, got)
		}
	}
	got := Analyze([]models.Exchange{page("https://app.example.test/page",
		`<base.foo href="https://evil.example.test/"><link rel="manifest" href="/m.json">`)})
	if len(got) != 1 || len(got[0].Shapes) != 1 || got[0].Shapes[0] != "link:same-origin" {
		t.Errorf("base.foo retargeted manifest link: %+v want link:same-origin", got)
	}
	got = Analyze([]models.Exchange{page("https://app.example.test/page",
		`<link rel="manifest" href="https://evil.example.test/m.json">`)})
	if len(got) != 1 || len(got[0].Shapes) != 1 || got[0].Shapes[0] != "link:cross-origin" {
		t.Errorf("link control: %+v want link:cross-origin", got)
	}
}
