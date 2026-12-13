package redirect

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Added 2026-12-13: this module had no fuzz target.
// A unique marker rides in the URL and bodies; it
// must never reach Detail.
func FuzzAnalyzeNeverLeaksMarker(f *testing.F) {
	f.Add("GET", "https://api.example.test/v1/items", 200, "{}")
	f.Add("POST", "https://api.example.test/cb?next=/home", 302, "<x/>")
	f.Fuzz(func(t *testing.T, method, url string, status int, body string) {
		const marker = "FUZZMARKERVALUE"
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: method,
				URL: url + "?m=" + marker, Status: status,
				RequestBody: marker + body, ResponseBody: marker + body},
			{IdentityLabel: "bob", Method: method, URL: url, Status: status},
		})
		for _, e := range entries {
			if strings.Contains(e.Detail(), marker) {
				t.Fatalf("marker leaked: %s", e.Detail())
			}
		}
	})
}
