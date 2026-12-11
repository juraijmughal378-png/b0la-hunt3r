package deserial

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// The canary rides beside a marker in the body and in
// the URL query; no entry may ever contain it.
func FuzzAnalyzeNeverLeaksBody(f *testing.F) {
	f.Add(`O:8:"stdClass":0:{}`)
	f.Add("value: !!python/object/apply:os.system ['id']\n")
	f.Fuzz(func(t *testing.T, body string) {
		body = strings.ReplaceAll(body, "canary-secret", "x")
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", Status: 200,
				URL:         "https://api.example.test/load?token=canary-secret",
				RequestBody: body + " canary-secret"},
		})
		for _, e := range entries {
			if strings.Contains(e.Detail(), "canary-secret") ||
				strings.Contains(e.Endpoint, "canary-secret") {
				t.Fatalf("body leaked: %+v", e)
			}
		}
	})
}
