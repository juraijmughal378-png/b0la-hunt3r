package apikeyleak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// The canary rides inside a labelled secret value and in
// a request URL; no entry, endpoint or detail may ever
// contain it. The host is kept by design, as every
// module keeps its endpoint host.
func FuzzAnalyzeNeverLeaksValue(f *testing.F) {
	f.Add("alice", 200)
	f.Add("anonymous", 500)
	f.Fuzz(func(t *testing.T, identity string, status int) {
		identity = strings.ReplaceAll(identity, "canary-secret", "x")
		if len(identity) > 32 {
			identity = identity[:32]
		}
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", Status: 200,
				URL:         "https://api.example.test/keys?api_key=canary-secret-value-123456",
				RequestBody: `{"api_key":"canary-secret-value-123456"}`},
			{IdentityLabel: identity, Method: "GET", Status: status,
				URL:          "https://api.example.test/keys/1",
				ResponseBody: `{"api_key":"canary-secret-value-123456"}`},
		})
		for _, e := range entries {
			if strings.Contains(e.Detail(), "canary-secret") ||
				strings.Contains(e.Endpoint, "canary-secret") ||
				strings.Contains(e.Pattern, "canary-secret") {
				t.Fatalf("value leaked: %+v", e)
			}
		}
	})
}
