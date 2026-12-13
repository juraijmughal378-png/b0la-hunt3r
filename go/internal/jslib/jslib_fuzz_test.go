package jslib

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/", `<script src="https://cdn.example.test/jquery-3.4.1.min.js"></script>`, 200)
	f.Add("https://app.example.test/", `<script src="https://cdn.example.test/angular-1.8.2.min.js"></script>`, 200)
	f.Add("https://app.example.test/", `<script src="https://cdn.example.test/react-18.3.1.min.js"></script>`, 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status},
		})
		known := map[string]bool{
			VerdictOutdatedVulnerable: true,
			VerdictEOL:                true,
			VerdictDeprecated:         true,
			VerdictVersioned:          true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
