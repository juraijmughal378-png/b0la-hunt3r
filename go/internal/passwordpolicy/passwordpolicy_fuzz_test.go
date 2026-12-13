package passwordpolicy

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/signup",
		`<form action="/signup"><input type="password" name="p"></form>`, 200)
	f.Add("https://app.example.test/change-password",
		`<form action="/change-password"><input type="password" minlength="14" autocomplete="new-password"></form>`, 200)
	f.Add("https://app.example.test/login",
		`<form action="/login"><input type="password" name="p"></form>`, 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status},
		})
		known := map[string]bool{
			VerdictNoMinlength:               true,
			VerdictWeakMinlength:             true,
			VerdictNoNewPasswordAutocomplete: true,
			VerdictStrongShape:               true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
