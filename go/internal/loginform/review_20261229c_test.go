package loginform

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 third pass: a one-time-code field
// (autocomplete="one-time-code") and a text field named
// passcode carry a credential like a password field, but
// neither was recognised, so a GET form put the code in
// the URL unflagged. password_hint stays quiet and a real
// password input still flags (positive controls).
func TestReview20261229cOneTimeCodeField(t *testing.T) {
	for _, field := range []string{
		`<input type="text" name="code" autocomplete="one-time-code">`,
		`<input type="text" name="passcode">`,
		`<input name="pin_code">`,
	} {
		body := `<form method="get" action="/login">` + field + `</form>`
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/login", body)})
		if e, ok := verdicts(entries)[VerdictPasswordViaGET]; !ok || !e.Loud {
			t.Errorf("field %s: password-via-GET missing: %+v", field, entries)
		}
	}
	body := `<form method="get" action="/login">` +
		`<input type="text" name="password_hint"></form>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login", body)})
	if len(entries) != 0 {
		t.Fatalf("password_hint flagged: %+v", entries)
	}
	body = `<form method="get" action="/login">` +
		`<input type="password" name="p" autocomplete="current-password"></form>`
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/login", body)})
	if _, ok := verdicts(entries)[VerdictPasswordViaGET]; !ok {
		t.Fatalf("password input control lost: %+v", entries)
	}
}
