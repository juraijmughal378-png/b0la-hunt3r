package workerguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/app", `<script>new Worker("http://cdn.other.test/w.js");</script>`, 200)
	f.Add("https://app.example.test/app", `<script>new SharedWorker(URL.createObjectURL(b));</script>`, 200)
	f.Add("https://app.example.test/app", `<script>new Worker("/w.js");</script>`, 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status},
		})
		known := map[string]bool{
			VerdictHTTPScript:        true,
			VerdictCrossOriginScript: true,
			VerdictInlineScript:      true,
			VerdictSameOriginScript:  true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
