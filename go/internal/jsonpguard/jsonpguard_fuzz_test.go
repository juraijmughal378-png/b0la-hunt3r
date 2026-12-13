package jsonpguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/api/account?callback=cb1",
		"application/javascript", `cb1({"ok":true})`, 200)
	f.Add("https://app.example.test/api/widgets?jsonp=cb2",
		"application/json", `{"ok":true}`, 200)
	f.Fuzz(func(t *testing.T, rawURL, contentType, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				Status: status, ResponseBody: body,
				ResponseHeaders: []models.HeaderRecord{
					{Name: "content-type", Present: true, Value: contentType},
				}},
		})
		known := map[string]bool{
			VerdictCallbackJavaScript: true,
			VerdictCallbackReflected:  true,
			VerdictCallbackJSON:       true,
			VerdictCallbackSensitive:  true, VerdictCallbackHTML: true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
