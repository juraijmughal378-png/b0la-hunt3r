package autocompleteguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: a submitter formmethod="get" override
// submits the whole form by GET even when the form itself
// says post, so a sensitive field rides in the URL.
func TestReviewSubmitterFormmethodGetLoud(t *testing.T) {
	for _, body := range []string{
		`<form method="post"><input name="ssn" autocomplete="off"><input type="submit" formmethod="get"></form>`,
		`<form method="post"><input name="ssn" autocomplete="off"><button formmethod="get">go</button></form>`,
		`<form method="post"><input name="ssn" autocomplete="off"><input type="image" formmethod="get"></form>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/pay", body)})
		e, ok := verdicts(entries)[VerdictSensitiveViaGet]
		if !ok || !e.Loud {
			t.Fatalf("body %s entries = %+v", body, entries)
		}
	}
	// Positive controls: non-submitter and disabled
	// submitters cannot trigger the GET submission.
	for _, body := range []string{
		`<form method="post"><input name="ssn" autocomplete="off"><button type="button" formmethod="get">b</button></form>`,
		`<form method="post"><input name="ssn" autocomplete="off"><input type="submit" formmethod="get" disabled></form>`,
		`<form method="post"><input name="ssn" autocomplete="off"><input type="submit" formmethod="post"></form>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/pay", body)})
		if _, ok := verdicts(entries)[VerdictSensitiveViaGet]; ok {
			t.Fatalf("control body %s entries = %+v", body, entries)
		}
	}
}
