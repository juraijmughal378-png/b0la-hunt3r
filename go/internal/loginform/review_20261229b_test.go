package loginform

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 second pass: a credential field
// rendered as plain text but named for the password
// (name="password", no autocomplete marker) was not a
// password field at all here, so a GET form carrying it
// put the typed password in the URL unflagged. A
// password_hint text field is not a credential and a
// real password input still flags (positive controls).
func TestReview20261229bNamedTextCredentialField(t *testing.T) {
	for _, field := range []string{
		`<input type="text" name="password">`,
		`<input name="current_password">`,
		`<input type="text" name="passwd">`,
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
