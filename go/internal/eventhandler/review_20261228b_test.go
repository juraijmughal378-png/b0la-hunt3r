package eventhandler

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: a string first argument to
// setTimeout/setInterval is compiled and run like eval.
func TestReviewTimerStringHandler(t *testing.T) {
	for _, body := range []string{
		`<button onclick="setTimeout('go()', 0)">a</button>`,
		`<button onclick="window.setInterval('go()', 0)">a</button>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/home", body)})
		e, ok := verdicts(entries)[VerdictDangerousHandler]
		if !ok || !e.Loud {
			t.Fatalf("body %s entries = %+v", body, entries)
		}
	}
	// Positive controls: a function reference and an
	// arrow callback are ordinary handlers.
	for _, body := range []string{
		`<button onclick="setTimeout(save, 0)">a</button>`,
		`<button onclick="setInterval(() => save(), 0)">a</button>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/home", body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictInlineHandlers || entries[0].Loud {
			t.Fatalf("control body %s entries = %+v", body, entries)
		}
	}
}
