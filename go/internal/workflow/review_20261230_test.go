package workflow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave5 (2026-12-30): short provider keys printed verbatim
// as identity labels and template segments, and a hand-built
// Detail echoed secret fields.
func TestReview20261230ProviderKeysAndDetailScrub(t *testing.T) {
	for _, secret := range []string{
		"gsk_SHORTSECRET1", "xai-SHORTSECRET1", "SG.SHORTSECRET1",
		"shpat_SHORTSECRET1", "ya29.SHORTSECRET1", "dop_v1_SHORTSECRET1",
		"r8_SHORTSECRET1", "pplx-SHORTSECRET1", "sq0atp-SHORTSECRET1",
		"hvs.SHORTSECRET1",
	} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: secret, Method: "POST", Status: 200,
				URL: "https://app.test/orders/1001/cancel/" + secret},
		})
		if len(entries) != 1 {
			t.Fatalf("%s: entries = %+v", secret, entries)
		}
		joined := entries[0].Host + entries[0].Template + entries[0].Detail() +
			strings.Join(entries[0].ServedBy, ",")
		if strings.Contains(strings.ToLower(joined), "shortsecret1") {
			t.Fatalf("%s leaked: %q", secret, joined)
		}
	}
	hand := Entry{Host: "gsk_SHORTSECRET1.example.test",
		Template:    "/orders/gsk_SHORTSECRET1/cancel",
		Transitions: []string{"gsk_SHORTSECRET1"},
		Hits:        -1, Served: 5, Refused: -2,
		ServedBy:        []string{"gsk_SHORTSECRET1", "alice@example.test"},
		DistinctObjects: 1, CrossObjects: 9}
	if d := hand.Detail(); strings.Contains(strings.ToLower(d), "shortsecret1") ||
		strings.Contains(d, "alice@example.test") {
		t.Fatalf("hand-built detail leaked: %q", d)
	}
	// Positive control: a plain identity and route still print.
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://app.test/orders/1001/cancel"},
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed ||
		!strings.Contains(entries[0].Detail(), "alice") {
		t.Fatalf("positive control broken: %+v", entries)
	}
}
