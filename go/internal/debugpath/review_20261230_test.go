package debugpath

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave5 (2026-12-30): short provider keys whose prefixes were
// missing from the secret lists printed verbatim as identity
// labels and endpoint segments.
func TestReview20261230ProviderKeyPrefixesRedacted(t *testing.T) {
	for _, secret := range []string{
		"gsk_SHORTSECRET1", "xai-SHORTSECRET1", "SG.SHORTSECRET1",
		"shpat_SHORTSECRET1", "ya29.SHORTSECRET1", "dop_v1_SHORTSECRET1",
		"r8_SHORTSECRET1", "pplx-SHORTSECRET1", "sq0atp-SHORTSECRET1",
		"hvs.SHORTSECRET1", "AIzaSHORTSECRET1",
	} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: secret, Method: "GET", Status: 200,
				URL: "https://app.test/actuator/" + secret},
		})
		if len(entries) != 1 {
			t.Fatalf("%s: entries = %+v", secret, entries)
		}
		joined := entries[0].Endpoint + entries[0].Detail() +
			strings.Join(entries[0].Identities, ",")
		if strings.Contains(strings.ToLower(joined), "shortsecret1") {
			t.Fatalf("%s leaked: %q", secret, joined)
		}
	}
	// Positive control: a plain identity and endpoint still print.
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.test/actuator/health"},
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed ||
		!strings.Contains(entries[0].Detail(), "alice") {
		t.Fatalf("positive control broken: %+v", entries)
	}
}
