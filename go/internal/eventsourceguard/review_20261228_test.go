package eventsourceguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: new EventSource(new URL(...), ...)
// hides the literal target inside a URL constructor.
func TestReviewEventSourceURLConstructor(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/feed",
			`<script>new EventSource(new URL("https://api.other.example.test/s"), {withCredentials: true})</script>`),
	})
	e, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]
	if !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// Positive control: same-origin URL constructor stays
	// quiet.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/feed",
			`<script>new EventSource(new URL("https://app.example.test/s"), {withCredentials: true})</script>`),
	})
	if _, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]; ok {
		t.Fatalf("control entries = %+v", entries)
	}
}
