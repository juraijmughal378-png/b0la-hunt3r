package paramtype

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("GET", "https://api.example.test/users?id[$ne]=1", "", 200)
	f.Add("POST", "https://api.example.test/pay", `{"amount":"100"}`, 200)
	f.Add("GET", "https://api.example.test/x?a[]=1&a=2", "b[c]=3", 400)
	f.Fuzz(func(t *testing.T, method, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: method, URL: rawURL,
				RequestBody: body, Status: status},
			{IdentityLabel: "bob", Method: method, URL: rawURL,
				RequestBody: body, Status: 200},
		})
		known := map[string]bool{
			VerdictOperatorObject: true, VerdictMultiType: true,
			VerdictArrayParam: true, VerdictObjectParam: true,
			VerdictRefused: true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
