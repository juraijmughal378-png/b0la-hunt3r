package fontguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/app",
		`<style>@font-face{src:url("http://cdn.example.test/x.woff2");font-display:swap}</style>`, 200)
	f.Add("https://app.example.test/app",
		`<style>@font-face{src:local("X"),url(/x.woff2)}</style>`, 200)
	f.Add("https://app.example.test/app",
		`<style>@font-face{font-family:X}</style>`, 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status},
		})
		known := map[string]bool{
			VerdictHTTPFont:              true,
			VerdictCrossOriginNoCORSHint: true,
			VerdictCrossOriginFont:       true,
			VerdictDataFont:              true,
			VerdictSameOriginFont:        true,
			VerdictNoFontDisplay:         true,
			VerdictMalformed:             true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
