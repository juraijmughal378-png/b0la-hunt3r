package iframesandbox

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/home",
		`<iframe src="https://widget.example.test/"></iframe>`, 200)
	f.Add("https://app.example.test/home",
		`<iframe srcdoc="<p>hi</p>" sandbox="allow-scripts"></iframe>`, 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		const marker = "MARKERLEAK12345"
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET",
				URL: rawURL + "?q=" + marker,
				ResponseBody: body +
					`<iframe src="https://x.example.test/?q=` + marker + `"></iframe>` +
					`<iframe srcdoc="` + marker + `"></iframe>`,
				Status: status},
		})
		known := map[string]bool{VerdictCrossOriginUnsandboxed: true,
			VerdictEscapeCombo: true, VerdictOpaqueUnsandboxed: true,
			VerdictSandboxed: true, VerdictSrcdoc: true,
			VerdictSameOriginUnsandboxed: true}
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
