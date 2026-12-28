package loginform

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 wave S: a password form whose
// action URL itself carries userinfo credentials puts
// a password in the URL (logs, history) even when the
// host and scheme look clean. The credential value
// never prints.
func TestReview20261228ActionUserinfo(t *testing.T) {
	body := `<form method="post" action="https://alice:plainpw9@app.example.test/login">` +
		`<input type="password" name="p" autocomplete="current-password"></form>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login", body),
	})
	e, ok := verdicts(entries)[VerdictActionCredentials]
	if !ok || !e.Loud {
		t.Fatalf("userinfo action not loud: %+v", entries)
	}
	if strings.Contains(e.Detail(), "plainpw9") ||
		strings.Contains(strings.Join(e.Hosts, ","), "plainpw9") {
		t.Fatalf("credential leaked: %+v", e)
	}
	// Positive control: clean same-origin https form
	// stays quiet inventory.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<form method="post" action="/login"><input type="password" name="p" autocomplete="current-password"></form>`),
	})
	if _, ok := verdicts(entries)[VerdictActionCredentials]; ok {
		t.Fatalf("clean form flagged: %+v", entries)
	}
	if len(entries) != 1 || entries[0].Verdict != VerdictPasswordForm {
		t.Fatalf("positive control changed: %+v", entries)
	}
}
