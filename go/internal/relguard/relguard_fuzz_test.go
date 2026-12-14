package relguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/app",
		`<link rel="modulepreload" href="http://cdn.example.test/m.js">`, 200)
	f.Add("https://app.example.test/app",
		`<link rel="preconnect" href="https://cdn.example.test" crossorigin>`, 200)
	f.Add("https://app.example.test/app",
		`<link rel="canonical" href="https://shop.example.test/app">`, 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status},
		})
		known := map[string]bool{
			VerdictHTTPCodePreload:         true,
			VerdictResourceHintCrossOrigin: true,
			VerdictPreloadNoCrossorigin:    true,
			VerdictCrossOriginPreload:      true,
			VerdictCanonicalMismatch:       true,
			VerdictAlternateHreflangHTTP:   true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
