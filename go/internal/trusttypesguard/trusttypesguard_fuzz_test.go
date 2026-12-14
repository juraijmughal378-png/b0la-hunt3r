package trusttypesguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/dashboard", "<meta http-equiv=\"Content-Security-Policy\" content=\"trusted-types *\">", 200)
	f.Add("https://app.example.test/dashboard", "<meta http-equiv=\"Content-Security-Policy\" content=\"require-trusted-types-for 'script'\">", 200)
	f.Add("https://app.example.test/dashboard", "<html><body>x</body></html>", 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status,
				ResponseHeaders: []models.HeaderRecord{
					{Name: "content-security-policy", Present: true,
						CSP: &models.CSPShape{TrustedTypes: true}},
					{Name: "reporting-endpoints", Present: true},
				}},
		})
		known := map[string]bool{
			VerdictWildcardPolicy: true,
			VerdictEnforced:       true,
			VerdictReportOnly:     true,
			VerdictPolicyOnly:     true,
			VerdictAbsentOnHTML:   true,
			VerdictUnjudgeable:    true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
