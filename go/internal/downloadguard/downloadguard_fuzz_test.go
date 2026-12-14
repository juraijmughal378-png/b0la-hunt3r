package downloadguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/files", `<a href="/f.zip" download>x</a>`, 200)
	f.Add("https://app.example.test/", "", 200)
	f.Add("", "<html><form><input></form></html>", 404)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status,
				ResponseHeaders: []models.HeaderRecord{
					{Name: "content-type", Present: true, Value: "text/html; charset=utf-8"},
					{Name: "content-disposition", Present: true},
				},
			},
		})
		known := map[string]bool{
			VerdictDangerousSchemeDownload: true,
			VerdictDownloadDowngrade:       true,
			VerdictAttachmentNoDisposition: true,
			VerdictCrossOriginDownload:     true,
			VerdictDispositionPresent:      true,
			VerdictSameOriginDownload:      true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
