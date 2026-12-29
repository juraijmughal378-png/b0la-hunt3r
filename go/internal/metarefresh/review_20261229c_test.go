package metarefresh

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 third pass: the refresh grammar skips
// ASCII whitespace only before the delay, so a content
// value led by a non-breaking or ideographic space is
// inert in a browser and never navigates. Unicode-aware
// trimming before the match flagged it as a loud
// cross-origin hop. ASCII padding still judges (controls).
func TestReview20261229cNonASCIIWhitespaceBeforeDelayInert(t *testing.T) {
	for _, pad := range []string{"\u00a0", "\u3000", "\u2003"} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/landing",
				`<meta http-equiv="refresh" content="`+pad+`5; url=https://evil.example.test/land">`),
		})
		if len(entries) != 0 {
			t.Errorf("pad %q must stay quiet: %+v", pad, entries)
		}
	}
	for _, pad := range []string{"", " ", "\t", "\f"} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/landing",
				`<meta http-equiv="refresh" content="`+pad+`5; url=https://evil.example.test/land">`),
		})
		if e, ok := verdicts(entries)[VerdictCrossOriginTarget]; !ok || !e.Loud {
			t.Errorf("pad %q must still flag loud: %+v", pad, entries)
		}
	}
}
