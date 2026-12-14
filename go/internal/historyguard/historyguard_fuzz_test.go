package historyguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/dashboard",
		`<script>history.pushState({}, "", "https://evil.example.test/login")</script>`, 200)
	f.Add("https://app.example.test/dashboard",
		`<script>history.pushState({access_token: "sample-token-value"}, "", "/dashboard")</script>`, 200)
	f.Add("https://app.example.test/dashboard",
		`<script>history.replaceState({}, "", "/dashboard/settings")</script>`, 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status},
		})
		known := map[string]bool{
			VerdictCrossOriginURL:    true,
			VerdictJavascriptURL:     true,
			VerdictForeignSchemeURL:  true,
			VerdictSameOriginURL:     true,
			VerdictDynamicURL:        true,
			VerdictNoURL:             true,
			VerdictSensitiveStateKey: true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
