package storageguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/app.js", "localStorage.setItem(\"auth_token\", value);", 200)
	f.Add("https://app.example.test/app.js", "sessionStorage.setItem(\"theme\", value); localStorage.clear();", 200)
	f.Add("https://app.example.test/app.js", "window.localStorage[\"user_password\"] = value;", 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status},
		})
		known := map[string]bool{
			VerdictLocalSensitiveKey:   true,
			VerdictSessionSensitiveKey: true,
			VerdictStorageUse:          true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
