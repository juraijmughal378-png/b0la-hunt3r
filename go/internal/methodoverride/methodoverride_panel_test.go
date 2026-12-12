package methodoverride

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Panel review 2026-12-12 (Gemini): legacy middleware
// also switches verbs on X-Original-HTTP-Method and
// X-Forwarded-Method; both are override carriers.
func TestLegacyOverrideHeaders(t *testing.T) {
	for _, name := range []string{"x-original-http-method", "x-forwarded-method"} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200,
				URL:            "https://api.example.test/orders/42",
				RequestHeaders: []models.HeaderRecord{{Name: name, Present: true}}},
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictHeaderOnSafe || !entries[0].Loud {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}
