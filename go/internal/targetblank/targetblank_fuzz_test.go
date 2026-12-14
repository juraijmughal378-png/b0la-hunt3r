package targetblank

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/home",
		`<a href="https://x.example.test/" target="_blank">x</a>`, 200)
	f.Add("https://app.example.test/home",
		`<a href="/local" target="_blank" rel="noopener">x</a>`, 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		const marker = "MARKERLEAK12345"
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET",
				URL: rawURL + "?q=" + marker,
				ResponseBody: body +
					`<a href="https://x.example.test/?q=` + marker +
					`" target="_blank">x</a>`,
				Status: status},
		})
		known := map[string]bool{VerdictCrossOriginNoRel: true,
			VerdictSameOriginNoRel: true, VerdictProtected: true}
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
