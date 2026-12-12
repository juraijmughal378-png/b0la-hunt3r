package sri

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/", `<script src="https://cdn.example.net/x.js"></script>`, 200)
	f.Add("https://app.example.test/", `<link rel="stylesheet" href="//cdn.example.net/a.css">`, 200)
	f.Add("http://127.0.0.1/", `<img src="http://img.example.net/p.png">`, 404)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status},
		})
		known := map[string]bool{
			VerdictScriptNoIntegrity: true, VerdictStyleNoIntegrity: true,
			VerdictMixedActive: true, VerdictMixedPassive: true,
			VerdictIntegrityObserved: true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
