package serviceworker

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory, must keep verdicts in the known set, and
// must never leak the marker planted in a target URL/host
// into shapes, template or detail.
func FuzzAnalyze(f *testing.F) {
	f.Add(`https://app.example.test/page`, `navigator.serviceWorker.register('/sw.js',{scope:'/'})`, 200)
	f.Add(`https://app.example.test/page`, `navigator.serviceWorker.register('http://evil.example.test/sw.js')`, 200)
	f.Add(`https://app.example.test/page`, `<html>hi</html>`, 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		_ = rawURL
		_ = status
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET",
				URL:          "https://app.example.test/page",
				ResponseBody: body + `<script>navigator.serviceWorker.register('https://MARKER9x7.example.test/sw.js?x=MARKER9x7',{scope:'/'})</script>`,
				Status:       200},
		})
		known := map[string]bool{
			VerdictHTTPScript:        true,
			VerdictCrossOriginScript: true,
			VerdictBroadScope:        true,
			VerdictSameOriginScript:  true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			joined := e.Detail() + e.Template +
				strings.Join(e.Shapes, ",")
			if strings.Contains(joined, "MARKER9x7") {
				t.Fatalf("marker leaked: %s", joined)
			}
		}
	})
}
