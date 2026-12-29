package frameguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29c: <iframe:foo> is an unknown element
// (the tag name runs to whitespace, "/" or ">"), not a
// frame, so its src/sandbox attributes frame nothing.
// The plain spelling still inventories.
func TestReview20261229cTagNameContinuation(t *testing.T) {
	for _, body := range []string{
		`<iframe:foo src="https://widget.example.net/x" sandbox="allow-scripts allow-same-origin"></iframe:foo>`,
		`<iframe.foo srcdoc="x" sandbox="allow-scripts allow-same-origin"></iframe.foo>`,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Errorf("unknown element flagged %q: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{page(
		`<iframe src="https://widget.example.net/x" sandbox="allow-scripts allow-same-origin"></iframe>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSandboxEscapeCombo || !entries[0].Loud {
		t.Errorf("iframe control: %+v want loud escape combo", entries)
	}
}
