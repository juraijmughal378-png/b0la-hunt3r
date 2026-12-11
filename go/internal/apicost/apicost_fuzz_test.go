package apicost

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyzeNeverLeaksValues(f *testing.F) {
	f.Add("limit=100000&token=canary-secret", `{"query":"query { a { b } }"}`, 200)
	f.Add("", "not json", 500)
	f.Fuzz(func(t *testing.T, query, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", Status: status,
				URL:         "http://lab.example.test/api/items?token=canary-secret&" + query,
				RequestBody: body, ResponseBody: body},
		})
		for _, e := range entries {
			if strings.Contains(e.Detail(), "canary-secret") ||
				strings.Contains(e.Endpoint, "canary-secret") {
				t.Fatalf("value leaked: %s", e.Detail())
			}
		}
	})
}
