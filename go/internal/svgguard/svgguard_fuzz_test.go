package svgguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/icon.svg", `<svg onload="x()"><script>y()</script></svg>`, 200)
	f.Add("https://app.example.test/icon.svg", `<svg><foreignObject><div>x</div></foreignObject></svg>`, 200)
	f.Add("https://app.example.test/icon.svg", `<svg><circle r="1"/></svg>`, 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status},
		})
		known := map[string]bool{
			VerdictScriptInSVG:    true,
			VerdictEventHandler:   true,
			VerdictJavaScriptHref: true,
			VerdictForeignObject:  true,
			VerdictCleanSVG:       true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
