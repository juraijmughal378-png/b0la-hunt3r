package formtransport

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/login",
		`<form method="post" action="/login"><input type="password"></form>`, 200)
	f.Add("https://app.example.test/pay",
		`<form action="http://x.example.test/pay"><input name="card_number"></form>`, 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		const marker = "MARKERLEAK12345"
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET",
				URL: rawURL + "?q=" + marker,
				ResponseBody: body +
					`<form method="post" action="http://x.example.test/a?q=` + marker +
					`"><input type="password" name="` + marker + `"></form>`,
				Status: status},
		})
		known := map[string]bool{VerdictSensitiveOverHTTP: true,
			VerdictSensitiveViaGET: true, VerdictCrossOriginSensitive: true,
			VerdictCrossOrigin: true, VerdictHTTPForm: true,
			VerdictHTTPSPost: true}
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
