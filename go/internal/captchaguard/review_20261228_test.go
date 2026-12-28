package captchaguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: data-sitekey with data-callback
// (the invisible reCAPTCHA / hCaptcha shape, where the
// provider class is added by script) is a captcha
// marker even without the provider class name.
func TestReviewDataSitekeyMarker(t *testing.T) {
	for _, body := range []string{
		`<form><input type="password"></form><div data-sitekey="k" data-callback="onSubmit"></div>`,
		`<form><input type="password"><button data-sitekey="k" data-callback="onSubmit">go</button></form>`,
	} {
		entries := Analyze([]models.Exchange{exchange("GET", "/login", "", body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveWithCaptcha || entries[0].Loud {
			t.Fatalf("body %s entries = %+v", body, entries)
		}
	}
	// Positive controls: a bare data-sitekey, and one
	// inside a comment, must not quiet the loud verdict.
	entries := Analyze([]models.Exchange{exchange("GET", "/login", "",
		`<form><input type="password"></form><div data-sitekey="k"></div>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveNoCaptcha || !entries[0].Loud {
		t.Fatalf("bare sitekey entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{exchange("GET", "/login", "",
		`<!-- <div data-sitekey="k"></div> --><form><input type="password"></form>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveNoCaptcha || !entries[0].Loud {
		t.Fatalf("control entries = %+v", entries)
	}
}
