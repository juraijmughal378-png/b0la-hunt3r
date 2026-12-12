package csrfguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Panel review 2026-12-12: logout/telemetry surfaces are
// not loud CSRF signals.
func TestLowRiskPathNotLoud(t *testing.T) {
	cookie := []models.HeaderRecord{{Name: "cookie", Present: true}}
	for _, path := range []string{"/account/logout", "/telemetry/events", "/analytics/beacon"} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test" + path, RequestHeaders: cookie,
		}})
		for _, e := range entries {
			if e.Loud {
				t.Fatalf("%s must not flag loud: %+v", path, e)
			}
		}
	}
}
