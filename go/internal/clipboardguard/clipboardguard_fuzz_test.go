package clipboardguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/share", "navigator.clipboard.writeText(document.cookie);", 200)
	f.Add("https://app.example.test/paste", "navigator.clipboard.readText().then(use);", 200)
	f.Add("https://app.example.test/copy", "document.execCommand(\"copy\");", 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status},
		})
		known := map[string]bool{
			VerdictWriteSensitiveSource: true,
			VerdictRead:                 true,
			VerdictWrite:                true,
			VerdictExecCommandCopy:      true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
