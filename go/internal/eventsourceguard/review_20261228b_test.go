package eventsourceguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: new URL(relative, base) resolves
// against the literal base, not the page, so a relative
// path with a cross-origin base is credentialed
// cross-origin.
func TestReviewEventSourceURLBaseArg(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/feed",
			`<script>new EventSource(new URL("/s", "https://api.other.example.test"), {withCredentials: true})</script>`),
	})
	e, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]
	if !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// Positive controls: a same-origin base stays quiet,
	// and an absolute same-origin URL ignores a
	// cross-origin base, as browsers do.
	for _, body := range []string{
		`<script>new EventSource(new URL("/s", "https://app.example.test"), {withCredentials: true})</script>`,
		`<script>new EventSource(new URL("https://app.example.test/s", "https://api.other.example.test"), {withCredentials: true})</script>`,
	} {
		entries = Analyze([]models.Exchange{
			page("https://app.example.test/feed", body),
		})
		if _, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]; ok {
			t.Fatalf("control body %s entries = %+v", body, entries)
		}
	}
}
