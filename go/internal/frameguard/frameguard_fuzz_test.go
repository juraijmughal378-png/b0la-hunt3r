package frameguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/", `<iframe src="https://widget.example.net/x"></iframe>`, 200)
	f.Add("https://app.example.test/", `<iframe src="//widget.example.net/x" sandbox="allow-scripts"></iframe>`, 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status},
		})
		known := map[string]bool{
			VerdictCrossOriginUnsandboxed: true,
			VerdictSandboxEscapeCombo:     true,
			VerdictHTTPFrame:              true,
			VerdictSandboxed:              true,
			VerdictSameOrigin:             true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
