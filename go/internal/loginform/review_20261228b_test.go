package loginform

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b wave AZ: a credential field
// rendered as type=text but marked autocomplete=
// current/new-password still submits the password;
// over http that is the cleartext shape.
func TestReview20261228bTextCredentialField(t *testing.T) {
	for _, ac := range []string{"current-password", "new-password"} {
		body := `<form method="post" action="http://app.example.test/login">` +
			`<input type="text" name="p" autocomplete="` + ac + `"></form>`
		entries := Analyze([]models.Exchange{
			page("http://app.example.test/login", body),
		})
		e, ok := verdicts(entries)[VerdictPasswordOverHTTP]
		if !ok || !e.Loud {
			t.Errorf("autocomplete=%s text field not loud: %+v", ac, entries)
		}
	}
	// Positive control: real password field still loud;
	// ordinary username text field stays quiet.
	entries := Analyze([]models.Exchange{
		page("http://app.example.test/login",
			`<form method="post" action="http://app.example.test/login"><input type="password" name="p" autocomplete="current-password"></form>`),
	})
	if _, ok := verdicts(entries)[VerdictPasswordOverHTTP]; !ok {
		t.Fatalf("positive control lost: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("http://app.example.test/login",
			`<form method="post" action="http://app.example.test/login"><input type="text" name="u" autocomplete="username"></form>`),
	})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("username field loud: %+v", entries)
		}
	}
}
