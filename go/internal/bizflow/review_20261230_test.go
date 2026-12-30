package bizflow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave5 (2026-12-30): short provider keys printed verbatim
// as identity labels and template segments, and a hand-built
// Detail echoed secret method/flow/step fields and invalid
// statuses.
func TestReview20261230ProviderKeysAndDetailScrub(t *testing.T) {
	for _, secret := range []string{
		"gsk_SHORTSECRET1", "xai-SHORTSECRET1", "SG.SHORTSECRET1",
		"shpat_SHORTSECRET1", "ya29.SHORTSECRET1", "dop_v1_SHORTSECRET1",
		"r8_SHORTSECRET1", "pplx-SHORTSECRET1", "sq0atp-SHORTSECRET1",
		"hvs.SHORTSECRET1",
	} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: secret, Method: "POST", Status: 200,
				URL:         "https://app.test/checkout/" + secret,
				RequestBody: `{"price":1}`},
		})
		if len(entries) == 0 {
			t.Fatalf("%s: no entries", secret)
		}
		for _, e := range entries {
			joined := e.Host + e.Template + e.Detail() +
				strings.Join(e.Identities, ",")
			if strings.Contains(strings.ToLower(joined), "shortsecret1") {
				t.Fatalf("%s leaked: %q", secret, joined)
			}
		}
	}
	hand := Entry{Method: "gsk_SHORTSECRET1", Flow: "gsk_SHORTSECRET1",
		Template: "/checkout", Verdict: VerdictStepSkip,
		Step: "gsk_SHORTSECRET1", Hits: 1,
		Identities: []string{"alice"}, Statuses: []int{999, -1, 200, 200}}
	if d := hand.Detail(); strings.Contains(strings.ToLower(d), "shortsecret1") ||
		strings.Contains(d, "999") || strings.Contains(d, "-1") {
		t.Fatalf("hand-built detail leaked/inflated: %q", d)
	}
	// Positive control: a plain identity and flow still print.
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://app.test/checkout", RequestBody: `{"price":1}`},
	})
	found := false
	for _, e := range entries {
		if e.Verdict == VerdictClientPriced &&
			strings.Contains(e.Detail(), "alice") {
			found = true
		}
	}
	if !found {
		t.Fatalf("positive control broken: %+v", entries)
	}
}
