package domsink

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: a timer whose first argument is a
// tainted source expression executes that string as code,
// exactly like the string-literal timer shape.
func TestReviewTimerWithSourceArgument(t *testing.T) {
	for _, body := range []string{
		`<script>setTimeout(location.hash.slice(1), 0)</script>`,
		`<script>setInterval(document.referrer, 1000)</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		e, ok := verdicts(entries)[VerdictSourceAndSink]
		if !ok || !e.Loud {
			t.Fatalf("body %s entries = %+v", body, entries)
		}
	}
	// Positive control: a function-reference timer is the
	// safe shape and stays unreported.
	entries := Analyze([]models.Exchange{page(`<script>setTimeout(save, 0)</script>`)})
	if len(entries) != 0 {
		t.Fatalf("control entries = %+v", entries)
	}
}
