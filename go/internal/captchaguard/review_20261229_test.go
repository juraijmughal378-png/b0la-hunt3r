package captchaguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: a submitter's formaction overrides
// the form action, so a form posting to a benign path
// whose submit button sends the submission to /login is
// a sensitive flow even with no password field and a
// non-sensitive page/form-action path.
func TestReview20261229SubmitterFormactionSensitive(t *testing.T) {
	for _, body := range []string{
		`<form action="/search"><input name="user"><button formaction="/login">go</button></form>`,
		`<form action="/search"><input name="user"><input type="submit" formaction="/checkout"></form>`,
		`<form action="/search"><input name="code"><input type="image" formaction="/verify"></form>`,
		`<form action="/search"><input name="user"><button type="bogus" formaction="/login">go</button></form>`,
	} {
		entries := Analyze([]models.Exchange{exchange("GET", "/search", "", body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveNoCaptcha || !entries[0].Loud {
			t.Fatalf("body %s entries = %+v", body, entries)
		}
	}
	// Positive controls: a captcha marker quiets the same
	// shape, and inert formaction carriers (non-submitter
	// type, disabled submitter, benign target) never make
	// the flow sensitive.
	entries := Analyze([]models.Exchange{exchange("GET", "/search", "",
		`<form action="/search"><input name="user"><button formaction="/login">go</button></form><div class="g-recaptcha"></div>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveWithCaptcha || entries[0].Loud {
		t.Fatalf("captcha control entries = %+v", entries)
	}
	for _, body := range []string{
		`<form action="/search"><input name="user"><button type="button" formaction="/login">go</button></form>`,
		`<form action="/search"><input name="user"><button type="reset" formaction="/login">go</button></form>`,
		`<form action="/search"><input name="user"><input type="text" formaction="/login"></form>`,
		`<form action="/search"><input name="user"><button formaction="/login" disabled>go</button></form>`,
		`<form action="/search"><input name="user"><button formaction="/results">go</button></form>`,
	} {
		entries := Analyze([]models.Exchange{exchange("GET", "/search", "", body)})
		if len(entries) != 0 {
			t.Fatalf("inert control body %s entries = %+v", body, entries)
		}
	}
}
