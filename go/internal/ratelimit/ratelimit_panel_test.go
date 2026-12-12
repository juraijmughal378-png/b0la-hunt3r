package ratelimit

import (
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Panel review 2026-12-12: threshold is per identity.
func TestThresholdPerIdentity(t *testing.T) {
	var spread []models.Exchange
	for i := 0; i < 20; i++ {
		spread = append(spread, models.Exchange{
			IdentityLabel: fmt.Sprintf("user%d", i), Method: "POST", Status: 200,
			URL:             "https://api.example.test/otp/verify",
			ResponseHeaders: []models.HeaderRecord{},
		})
	}
	for _, e := range Analyze(spread) {
		if e.Loud {
			t.Fatalf("20 hits across 20 identities must not flag loud: %+v", e)
		}
	}
}
