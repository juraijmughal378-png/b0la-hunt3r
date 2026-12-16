package smuggleguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/submit", "content-length", "transfer-encoding", 200)
	f.Add("https://app.example.test/submit", "transfer_encoding", "", 200)
	f.Add("https://app.example.test/submit", "te", "content-length", 400)
	f.Fuzz(func(t *testing.T, rawURL, reqName, respName string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", URL: rawURL,
				Status: status,
				RequestHeaders: []models.HeaderRecord{
					{Name: reqName, Present: true},
					{Name: "content-length", Present: true},
					{Name: "transfer-encoding", Present: true},
				},
				ResponseHeaders: []models.HeaderRecord{
					{Name: respName, Present: true},
				}},
		})
		known := map[string]bool{
			VerdictCLTEBothServed:   true,
			VerdictCLTEBothRefused:  true,
			VerdictTEObfuscatedName: true,
			VerdictResponseCLTE:     true,
			VerdictChunkedRequest:   true,
			VerdictCLObfuscatedName: true,
			VerdictDuplicateFraming: true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
