package metarefresh

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 second pass: http-equiv is an
// enumerated attribute — the refresh state is the exact
// (case-insensitive) keyword, so a padded spelling
// (" refresh ") is inert in a browser and never
// navigates. Trimming before the match flagged it as a
// loud cross-origin hop. The exact keyword in any case
// still judges (positive controls).
func TestReview20261229bPaddedHttpEquivInert(t *testing.T) {
	for _, equiv := range []string{" refresh ", "refresh ", " refresh"} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/landing",
				`<meta http-equiv="`+equiv+`" content="5; url=https://evil.example.test/land">`),
		})
		if len(entries) != 0 {
			t.Errorf("http-equiv %q must stay quiet: %+v", equiv, entries)
		}
	}
	for _, equiv := range []string{"refresh", "REFRESH", "Refresh"} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/landing",
				`<meta http-equiv="`+equiv+`" content="5; url=https://evil.example.test/land">`),
		})
		if e, ok := verdicts(entries)[VerdictCrossOriginTarget]; !ok || !e.Loud {
			t.Errorf("http-equiv %q must still flag loud: %+v", equiv, entries)
		}
	}
}
