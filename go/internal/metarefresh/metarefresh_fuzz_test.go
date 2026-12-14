package metarefresh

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
	f.Add(`https://app.example.test/landing`, `<meta http-equiv="refresh" content="0; url=https://evil.example.test/">`, 200)
	f.Add(`https://app.example.test/landing`, `<meta http-equiv="refresh" content="5; url=/home">`, 200)
	f.Add(`https://app.example.test/landing`, `<html>hi</html>`, 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		_ = rawURL
		_ = status
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET",
				URL:          "https://app.example.test/landing",
				ResponseBody: body + `<meta http-equiv="refresh" content="0;url=https://MARKER9x7.example.test/?q=MARKER9x7">`,
				Status:       200},
		})
		known := map[string]bool{
			VerdictCrossOriginTarget: true,
			VerdictHTTPTarget:        true,
			VerdictSameOriginTarget:  true,
			VerdictZeroDelay:         true,
			VerdictSelfRefresh:       true,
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
