package corspreflight

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Added 2026-12-13: this module had no fuzz target.
// The origin parameter value is a unique marker; it
// must never reach Detail or the endpoint template.
func FuzzAnalyzeNeverLeaksOriginValue(f *testing.F) {
	f.Add("OPTIONS", "https://api.example.test/v1/items", 200, "")
	f.Add("GET", "https://api.example.test/cb?origin=x", 200, "x")
	f.Fuzz(func(t *testing.T, method, url string, status int, origin string) {
		const marker = "FUZZORIGINMARKER"
		full := url
		if strings.Contains(full, "?") {
			full += "&origin=" + marker + origin
		} else {
			full += "?origin=" + marker + origin
		}
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: method, URL: full, Status: status, ResponseBody: marker + origin},
			{IdentityLabel: "bob", Method: "OPTIONS", URL: url, Status: status},
		})
		for _, e := range entries {
			if strings.Contains(e.Detail(), marker) ||
				strings.Contains(e.Endpoint, marker) {
				t.Fatalf("origin value leaked: %s", e.Detail())
			}
			if e.Hits < 1 || len(e.Identities) == 0 {
				t.Fatalf("entry counts out of range: %+v", e)
			}
		}
	})
}
