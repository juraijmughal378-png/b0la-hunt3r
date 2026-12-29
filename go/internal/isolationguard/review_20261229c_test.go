package isolationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29c: duplicate COEP headers combine into
// one comma-joined value exactly like COOP (2026-12-29b),
// so a single recorded combined value must be judged item
// by item — a require-corp COEP must not hide behind a
// first unsafe-none token. A comma inside a quoted
// parameter is no separator.
func TestReview20261229cCombinedCOEPValue(t *testing.T) {
	for _, value := range []string{
		"unsafe-none, require-corp",
		"unsafe-none, credentialless",
	} {
		entries := Analyze([]models.Exchange{
			page(hv("cross-origin-embedder-policy", value)),
		})
		if e, ok := verdicts(entries)[VerdictCOEPWithoutCOOP]; !ok || !e.Loud {
			t.Errorf("combined COEP %q: %+v want loud coep-without-coop", value, entries)
		}
	}
	// Controls: a plain require-corp still fires, an
	// unsafe-none alone does not, and a quoted comma does
	// not split a parameter into a token.
	entries := Analyze([]models.Exchange{
		page(hv("cross-origin-embedder-policy", "require-corp")),
	})
	if _, ok := verdicts(entries)[VerdictCOEPWithoutCOOP]; !ok {
		t.Errorf("plain COEP control lost: %+v", entries)
	}
	for _, value := range []string{
		"unsafe-none",
		`unsafe-none; report-to="a,require-corp"`,
	} {
		entries := Analyze([]models.Exchange{
			page(hv("cross-origin-embedder-policy", value)),
		})
		if _, ok := verdicts(entries)[VerdictCOEPWithoutCOOP]; ok {
			t.Errorf("COEP %q flagged coep-without-coop: %+v", value, entries)
		}
	}
}
