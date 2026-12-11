package webhook

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyzeNeverLeaksDestination(f *testing.F) {
	f.Add(`{"callback_url":"http://169.254.169.254/canary-secret"}`, 201)
	f.Add("not json", 500)
	f.Fuzz(func(t *testing.T, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", Status: status,
				URL:         "http://lab.example.test/api/webhooks?token=canary-secret",
				RequestBody: body},
		})
		for _, e := range entries {
			if strings.Contains(e.Detail(), "canary-secret") ||
				strings.Contains(e.Detail(), "169.254") ||
				strings.Contains(e.Endpoint, "canary-secret") {
				t.Fatalf("destination leaked: %s", e.Detail())
			}
		}
	})
}
