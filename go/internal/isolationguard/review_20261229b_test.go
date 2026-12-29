package isolationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b: duplicate COOP headers combine
// into one comma-joined value in a browser, so a single
// recorded "same-origin, unsafe-none" value is the same
// fail-closed shape as two headers — the first token
// alone must not read as isolation. A comma inside a
// quoted report-to parameter is not a separator.
func TestReview20261229bCombinedCOOPValue(t *testing.T) {
	for _, value := range []string{
		"same-origin, unsafe-none",
		"same-origin; report-to=x, unsafe-none",
	} {
		entries := Analyze([]models.Exchange{
			page(hv("cross-origin-opener-policy", value)),
		})
		e, ok := verdicts(entries)[VerdictCOOPUnsafeNone]
		if !ok || !e.Loud {
			t.Errorf("COOP %q: %+v want loud unsafe-none", value, entries)
		}
		if _, ok := verdicts(entries)[VerdictIsolated]; ok {
			t.Errorf("COOP %q also isolated: %+v", value, entries)
		}
	}
	// Positive controls: a plain isolating value, and one
	// whose quoted parameter contains a comma, stay quiet.
	for _, value := range []string{
		"same-origin",
		`same-origin; report-to="a,b"`,
	} {
		entries := Analyze([]models.Exchange{
			page(hv("cross-origin-opener-policy", value)),
		})
		if _, ok := verdicts(entries)[VerdictIsolated]; !ok {
			t.Errorf("COOP %q: %+v want isolated", value, entries)
		}
	}
}
