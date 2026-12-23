package apikeyleak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane Z adversarial review (2026-12-23): Stripe test /
// publishable values in a labelled field, repeated
// placeholder filler, and digit-heavy identity labels.
func TestLaneZStripeNonSecretLabelledQuiet(t *testing.T) {
	for _, value := range []string{
		"sk_test_" + strings.Repeat("Z", 20),
		"rk_test_" + strings.Repeat("Z", 20),
		"pk_live_" + strings.Repeat("Z", 20),
		"pk_test_" + strings.Repeat("Z", 20),
	} {
		body := `{"api_key":"` + value + `"}`
		if occs := scan(body, LocationResponseBody); len(occs) != 0 {
			t.Errorf("non-secret %s... inventoried: %v", value[:8], occs)
		}
	}
	// Control: a live secret in the same field still flags.
	live := `{"api_key":"` + fakeStripe + `"}`
	if occs := scan(live, LocationResponseBody); len(occs) != 1 {
		t.Errorf("live stripe scan = %d, want 1", len(occs))
	}
}

func TestLaneZRepeatedPlaceholderAndPeriodicFillerQuiet(t *testing.T) {
	bodies := []string{
		`{"k":"ghp_` + strings.Repeat("example", 5) + `12"}`,
		`{"api_key":"` + strings.Repeat("a", 20) + `"}`,
		`{"api_key":"` + strings.Repeat("ab", 10) + `"}`,
		`{"api_key":"` + strings.Repeat("null", 5) + `"}`,
	}
	for _, body := range bodies {
		if occs := scan(body, LocationResponseBody); len(occs) != 0 {
			t.Errorf("filler body inventoried: %v", occs)
		}
	}
	// Control: a non-periodic labelled value still flags,
	// and a provider shape with a single buried fragment
	// is not suppressed.
	if occs := scan(`{"api_key":"`+fakeLabel+`"}`, LocationResponseBody); len(occs) != 1 {
		t.Errorf("labelled control = %d, want 1", len(occs))
	}
}

func TestLaneZDigitHeavyIdentityNotPrinted(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "123-45-6789", Method: "GET",
			URL: "https://api.example.test/keys", Status: 200,
			ResponseBody: `{"k":"` + fakeAWS + `"}`},
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://api.example.test/keys", Status: 200,
			ResponseBody: `{"k":"` + fakeAWS + `"}`},
	})
	for _, e := range entries {
		if strings.Contains(e.Detail(), "123-45-6789") {
			t.Errorf("SSN-shaped identity printed: %q", e.Detail())
		}
		for _, id := range e.Identities {
			if strings.Contains(id, "123") {
				t.Errorf("digit-heavy identity recorded: %q", id)
			}
		}
	}
	hand := Entry{Method: "GET", Endpoint: "https://api.example.test/keys",
		Verdict: VerdictResponseBody, Pattern: PatternAWSAccessKeyID,
		Location: LocationResponseBody, Identities: []string{"5551234567"},
		Hits: 1, Statuses: []int{200}}
	if strings.Contains(hand.Detail(), "5551234567") {
		t.Errorf("hand-built detail printed phone-shaped identity: %q", hand.Detail())
	}
}
