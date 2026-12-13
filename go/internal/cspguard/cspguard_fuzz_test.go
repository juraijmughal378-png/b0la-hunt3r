package cspguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/", "<html></html>", 200)
	f.Add("https://app.example.test/",
		`<meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'">`, 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		shape := models.ParseCSPShape(body)
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status,
				ResponseHeaders: []models.HeaderRecord{
					{Name: "content-security-policy", Present: true, CSP: &shape},
				}},
			{IdentityLabel: "bob", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status},
		})
		known := map[string]bool{
			VerdictMissingOnHTML: true, VerdictReportOnlyOnly: true,
			VerdictScriptUnsafeInline: true, VerdictScriptUnsafeEval: true,
			VerdictScriptWildcard: true, VerdictScriptDataBlob: true,
			VerdictObjectSrcUnset: true, VerdictBaseURIUnset: true,
			VerdictFrameAncestorsUnset: true, VerdictMetaOnly: true,
			VerdictStrongShape: true, VerdictUnjudgeable: true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
