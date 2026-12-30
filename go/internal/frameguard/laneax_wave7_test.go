package frameguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AX wave7 (2026-12-30): one trailing root dot folds
// to the page origin; a double dot is an invalid host, not
// the page origin (cspguard 2026-12-28b parity).
func TestLaneAXDoubleTrailingDotNotSameOrigin(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<iframe src="https://app.example.test../x"></iframe>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginUnsandboxed || !entries[0].Loud {
		t.Fatalf("double-dot frame: %+v, want cross-origin loud", entries)
	}
	// Positive control: single root dot stays same-origin.
	entries = Analyze([]models.Exchange{
		page(`<iframe src="https://app.example.test./x"></iframe>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOrigin || entries[0].Loud {
		t.Fatalf("single-dot frame: %+v, want same-origin quiet", entries)
	}
}
