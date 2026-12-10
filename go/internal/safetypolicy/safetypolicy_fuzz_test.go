package safetypolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyzeNeverLeaksSecrets: arbitrary recorded traffic
// must never crash the audit or leak a planted secret into
// any emitted subject/detail.
func FuzzAnalyzeNeverLeaksSecrets(f *testing.F) {
	f.Add("GET", "https://api.example.test/x?token=planted-secret-1", 200, "")
	f.Add("POST", "https://api.example.test/login", 200, `{"api_key":"planted-secret-1"}`)
	f.Add("DELETE", "not a url", 0, "{broken json")
	f.Fuzz(func(t *testing.T, method, rawURL string, status int, body string) {
		exchanges := []models.Exchange{
			{IdentityLabel: "alice", Method: method, URL: rawURL, Status: status, RequestBody: body},
			{IdentityLabel: "alice", Method: "POST", URL: "https://other.example.test/hook",
				Status: 200, RequestBody: `{"api_key":"planted-secret-1"}`},
		}
		for _, entry := range Analyze(exchanges, nil) {
			if strings.Contains(entry.Subject+entry.Detail(), "planted-secret-1") {
				t.Fatalf("secret leaked: %+v", entry)
			}
		}
	})
}
