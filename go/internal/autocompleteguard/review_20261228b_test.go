package autocompleteguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 second pass: formmethod has no
// missing-value default, but its invalid-value default
// is the GET state — a submitter carrying formmethod
// with any value other than post/dialog (empty, "put",
// padded " post ") submits its form by GET even when
// the form itself says post.
func TestReviewInvalidFormmethodDefaultsGetLoud(t *testing.T) {
	for _, body := range []string{
		`<form method="post"><input name="ssn" autocomplete="off"><input type="submit" formmethod="put"></form>`,
		`<form method="post"><input name="ssn" autocomplete="off"><button formmethod="">go</button></form>`,
		`<form method="post"><input name="ssn" autocomplete="off"><input type="image" formmethod=" post "></form>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/pay", body)})
		e, ok := verdicts(entries)[VerdictSensitiveViaGet]
		if !ok || !e.Loud {
			t.Fatalf("body %s entries = %+v", body, entries)
		}
	}
	// Positive controls: an exact post override (any
	// case), no formmethod at all, and a disabled or
	// non-submitter carrier of an invalid formmethod
	// cannot trigger the GET submission.
	for _, body := range []string{
		`<form method="post"><input name="ssn" autocomplete="off"><input type="submit" formmethod="POST"></form>`,
		`<form method="post"><input name="ssn" autocomplete="off"><input type="submit"></form>`,
		`<form method="post"><input name="ssn" autocomplete="off"><input type="submit" formmethod="put" disabled></form>`,
		`<form method="post"><input name="ssn" autocomplete="off"><button type="button" formmethod="put">b</button></form>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/pay", body)})
		if _, ok := verdicts(entries)[VerdictSensitiveViaGet]; ok {
			t.Fatalf("control body %s entries = %+v", body, entries)
		}
	}
}
