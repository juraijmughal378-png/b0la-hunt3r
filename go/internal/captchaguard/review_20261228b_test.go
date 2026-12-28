package captchaguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 second pass: a classic script with
// the nomodule attribute never executes in a
// module-supporting browser, so a provider script (or
// render call) carried only by one is no captcha
// marker at all.
func TestReviewNomoduleScriptNotMarker(t *testing.T) {
	for _, body := range []string{
		`<form><input type="password"></form><script nomodule src="https://www.google.com/recaptcha/api.js"></script>`,
		`<form><input type="password"></form><script nomodule>grecaptcha.render("box")</script>`,
	} {
		entries := Analyze([]models.Exchange{exchange("GET", "/login", "", body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveNoCaptcha || !entries[0].Loud {
			t.Fatalf("body %s entries = %+v", body, entries)
		}
	}
	// Positive controls: the same script without
	// nomodule counts, and nomodule has no effect on a
	// module script, which still executes.
	for _, body := range []string{
		`<form><input type="password"></form><script src="https://www.google.com/recaptcha/api.js"></script>`,
		`<form><input type="password"></form><script type="module" nomodule src="https://www.google.com/recaptcha/api.js"></script>`,
		`<form><input type="password"></form><script type="module" nomodule>grecaptcha.render("box")</script>`,
	} {
		entries := Analyze([]models.Exchange{exchange("GET", "/login", "", body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveWithCaptcha || entries[0].Loud {
			t.Fatalf("control body %s entries = %+v", body, entries)
		}
	}
}
