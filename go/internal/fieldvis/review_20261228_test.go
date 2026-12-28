package fieldvis

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: authorisation fields beyond role/admin
// — isSuperuser, permissions, isStaff — and the cookie
// credential carrier were not sensitive-named, so a
// serializer emitting them read as a uniform field set.
func TestReviewAuthorisationAndCookieFields(t *testing.T) {
	for _, field := range []string{
		"isSuperuser", "permissions", "isStaff", "cookie", "setCookie",
	} {
		tmpl := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/users/42", 200,
				`{"`+field+`":"x","name":"a"}`),
		}))
		if tmpl.Verdict != VerdictSensitive {
			t.Errorf("field %q verdict = %s, want sensitive (%+v)",
				field, tmpl.Verdict, tmpl)
		}
	}
	// Positive controls: lookalike ordinary words stay quiet.
	for _, field := range []string{"cookbook", "staffing", "permissive"} {
		tmpl := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/users/42", 200,
				`{"`+field+`":"x","name":"a"}`),
		}))
		if tmpl.Verdict != VerdictUniform {
			t.Errorf("field %q verdict = %s, want uniform", field, tmpl.Verdict)
		}
	}
}
