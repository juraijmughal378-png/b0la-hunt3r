package mixedcontent

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary traffic must never panic, keep
// verdicts known, and never leak the marker planted in
// query strings / attribute values.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/home",
		`<script src="http://cdn.example.test/a.js"></script>`, 200)
	f.Add("https://app.example.test/home",
		`<img src="https://x.example.test/a.png">`, 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		const marker = "MARKERLEAK12345"
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET",
				URL: rawURL + "?q=" + marker,
				ResponseBody: body +
					`<script src="http://x.example.test/a.js?q=` + marker + `"></script>`,
				Status: status},
		})
		known := map[string]bool{VerdictActiveHTTP: true,
			VerdictPassiveHTTP: true, VerdictHTTPSSubresource: true}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			if strings.Contains(e.Detail()+e.Template+
				strings.Join(e.Shapes, ","), marker) {
				t.Fatalf("marker leaked: %+v", e)
			}
		}
	})
}
