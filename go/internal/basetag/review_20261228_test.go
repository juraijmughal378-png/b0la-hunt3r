package basetag

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: browsers collapse extra slashes after
// a special scheme / protocol-relative marker, so
// ////evil.example.test/ re-roots to that host.
func TestReviewQuadSlashBaseCrossOrigin(t *testing.T) {
	for _, href := range []string{"////evil.example.test/app/", "\\\\\\\\evil.example.test/app/"} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/page", `<base href="`+href+`">`),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginBase || !entries[0].Loud {
			t.Fatalf("href %s entries = %+v", href, entries)
		}
	}
	// Positive control: extra slashes to the page's own
	// host stay same-origin.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page", `<base href="////app.example.test/app/">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginBase || entries[0].Loud {
		t.Fatalf("control entries = %+v", entries)
	}
}
