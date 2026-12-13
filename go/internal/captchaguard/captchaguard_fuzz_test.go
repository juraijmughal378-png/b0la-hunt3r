package captchaguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory, must keep verdicts in the known set, and
// must never print a submitted token value in Detail.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/login", "g-recaptcha-response=FAKE-TOKEN-AAAA",
		"<html><form></form></html>", 200)
	f.Add("https://app.example.test/signup", "",
		`<html><div class="cf-turnstile"></div></html>`, 200)
	f.Fuzz(func(t *testing.T, rawURL, reqBody, respBody string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", URL: rawURL,
				Status: status, RequestBody: reqBody,
				ResponseBody: respBody},
			{IdentityLabel: "bob", Method: "POST", URL: rawURL,
				Status: status, RequestBody: reqBody,
				ResponseBody: respBody},
		})
		known := map[string]bool{
			VerdictSensitiveNoCaptcha:   true,
			VerdictSensitiveWithCaptcha: true,
			VerdictTokenReplayedShape:   true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			if d := e.Detail(); strings.Contains(d, "FAKE-TOKEN") {
				t.Fatalf("detail leaks token: %s", d)
			}
		}
	})
}
