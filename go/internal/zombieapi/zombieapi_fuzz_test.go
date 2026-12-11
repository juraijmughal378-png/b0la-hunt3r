package zombieapi

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// The planted canary rides in the response body and in
// a token-shaped path segment; neither may reach an
// entry template, host field or detail string. (A plain
// slug segment is kept by the shared template rule —
// only token-shaped segments fold — so the canary path
// segment is token-shaped, the shape a real secret in a
// URL takes.)
func FuzzAnalyzeNeverLeaksBodyValue(f *testing.F) {
	f.Add(`{"deprecated": true}`)
	f.Add(`{"deprecated": false}`)
	f.Fuzz(func(t *testing.T, extra string) {
		extra = strings.ReplaceAll(extra, "canary-secret", "x")
		body := `{"deprecated": true, "note": "canary-secret", "x": "` + extra + `"}`
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200,
				URL: "http://lab.example.test/v1/a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0/1", ResponseBody: body},
			{IdentityLabel: "alice", Method: "GET", Status: 200,
				URL: "http://lab.example.test/v2/items/1", ResponseBody: "{}"},
		})
		for _, e := range entries {
			if strings.Contains(e.Template, "a1b2c3d4") ||
				strings.Contains(e.Detail(), "canary-secret") {
				t.Fatalf("body/path value leaked: %+v", e)
			}
		}
	})
}
