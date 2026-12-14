package styleguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/home", `<style>@import "http://cdn.other.test/x.css";</style>`, 200)
	f.Add("https://app.example.test/home", `<style>.a{width:expression(x)}</style>`, 200)
	f.Add("https://app.example.test/home", `<style>@import "/base.css";</style>`, 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status},
		})
		known := map[string]bool{
			VerdictHTTPImport:        true,
			VerdictDangerousCSS:      true,
			VerdictCrossOriginImport: true,
			VerdictHTTPURLInHTTPS:    true,
			VerdictSameOriginImport:  true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
