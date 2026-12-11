package bizflow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// The planted canary rides in a request body (as a
// coupon code and a price-shaped value) and in a
// token-shaped path segment; none of it may reach an
// entry field, template or detail string.
func FuzzAnalyzeNeverLeaksBodyValue(f *testing.F) {
	f.Add(`{"total": 1}`)
	f.Add(`{"quantity": -1}`)
	f.Fuzz(func(t *testing.T, extra string) {
		extra = strings.ReplaceAll(extra, "canary-secret", "x")
		body := `{"total": 999, "quantity": -2, "code": "canary-secret", "x": "` + extra + `"}`
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", Status: 200,
				URL:         "http://lab.example.test/api/checkout/a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0",
				RequestBody: body},
			{IdentityLabel: "alice", Method: "POST", Status: 200,
				URL: "http://lab.example.test/api/cart", RequestBody: "{}"},
		})
		for _, e := range entries {
			if strings.Contains(e.Template, "a1b2c3d4") ||
				strings.Contains(e.Detail(), "canary-secret") ||
				strings.Contains(e.Detail(), "999") {
				t.Fatalf("body/path value leaked: %+v", e)
			}
		}
	})
}
