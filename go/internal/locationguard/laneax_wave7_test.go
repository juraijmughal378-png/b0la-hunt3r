package locationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AX wave7 (2026-12-30): one trailing root dot is the
// same host a browser navigates to; a double dot is not.
func TestLaneAXTrailingDotSameOrigin(t *testing.T) {
	for _, ex := range []models.Exchange{
		page("https://app.example.test/a",
			`<script>location.assign("https://app.example.test./home")</script>`),
		page("https://app.example.test./a",
			`<script>location.assign("https://app.example.test/home")</script>`),
		page("https://app.example.test/a",
			`<script>location.href = "//app.example.test./home"</script>`),
	} {
		entries := Analyze([]models.Exchange{ex})
		if len(entries) != 1 || entries[0].Verdict != VerdictSameOrigin {
			t.Errorf("trailing-dot same host %q: %+v, want same-origin", ex.URL, entries)
		}
	}
	// Positive controls: double dot and a real partner host
	// stay cross-origin.
	for _, body := range []string{
		`<script>location.assign("https://app.example.test../home")</script>`,
		`<script>location.assign("https://partner.example.test./home")</script>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictCrossOrigin {
			t.Errorf("control %q: %+v, want cross-origin", body, entries)
		}
	}
}
