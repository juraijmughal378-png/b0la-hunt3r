package cookieprefix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/login", "host", false, true, false, 302)
	f.Add("https://app.example.test/", "secure", true, false, true, 200)
	f.Add("https://app.example.test/", "planted", false, false, false, 500)
	f.Fuzz(func(t *testing.T, rawURL, prefix string, secure, domain, pathRoot bool, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL, Status: status,
				ResponseHeaders: []models.HeaderRecord{
					{Name: "set-cookie", Present: true, Cookies: []models.CookieFlags{
						{Prefix: prefix, Secure: secure, DomainPresent: domain, PathRoot: pathRoot},
					}},
				}},
		})
		known := map[string]bool{
			VerdictHostViolation:   true,
			VerdictSecureViolation: true,
			VerdictCaseMismatch:    true,
			VerdictHostOK:          true,
			VerdictSecureOK:        true,
			VerdictUnjudgeable:     true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
