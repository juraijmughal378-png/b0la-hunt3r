package existoracle

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave5 (2026-12-30): per-request counters (retry_after,
// attempt, expires_in) fabricated a body split between two
// copies of one error variant; missing provider prefixes
// leaked as identity labels; a hand-built status-split
// verdict with only 403s still asserted both classes.
func TestReview20261230DynamicCountersPrefixesAndDetailGuard(t *testing.T) {
	for _, pair := range [][2]string{
		{`{"error":"not found","retry_after":30}`, `{"error":"not found","retry_after":29}`},
		{`{"error":"not found","attempt":1}`, `{"error":"not found","attempt":2}`},
		{`{"error":"not found","expires_in":3600}`, `{"error":"not found","expires_in":3599}`},
	} {
		got := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 403,
				URL: "https://app.test/api/orders/1001", ResponseBody: pair[0]},
			{IdentityLabel: "alice", Method: "GET", Status: 403,
				URL: "https://app.test/api/orders/1002", ResponseBody: pair[1]},
		})
		if len(got) != 1 || got[0].Verdict != VerdictNoSplit {
			t.Fatalf("counter fabricated split: %+v", got)
		}
	}
	// Positive control: distinct variant words still split.
	got := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 403,
			URL:          "https://app.test/api/orders/1001",
			ResponseBody: `{"error":"owner only variant"}`},
		{IdentityLabel: "alice", Method: "GET", Status: 403,
			URL:          "https://app.test/api/orders/1002",
			ResponseBody: `{"error":"missing variant"}`},
	})
	if len(got) != 1 || got[0].Verdict != VerdictBodySplit {
		t.Fatalf("positive control broken: %+v", got)
	}
	for _, secret := range []string{
		"gsk_SHORTSECRET1", "xai-SHORTSECRET1", "SG.SHORTSECRET1",
		"ya29.SHORTSECRET1", "r8_SHORTSECRET1", "pplx-SHORTSECRET1",
		"sq0atp-SHORTSECRET1", "hvs.SHORTSECRET1",
	} {
		got := Analyze([]models.Exchange{
			{IdentityLabel: secret, Method: "GET", Status: 403,
				URL: "https://app.test/api/orders/1001", ResponseBody: `{"error":"x"}`},
			{IdentityLabel: secret, Method: "GET", Status: 404,
				URL: "https://app.test/api/orders/1002", ResponseBody: `{"error":"x"}`},
		})
		joined := got[0].Template + got[0].Detail() +
			strings.Join(got[0].Identities, ",")
		if strings.Contains(strings.ToLower(joined), "shortsecret1") {
			t.Fatalf("%s leaked: %q", secret, joined)
		}
	}
	hand := TemplateAnalysis{Template: "/api/orders/{id}", ErrorCount: 2,
		Statuses: map[int]int{403: 2}, Verdict: VerdictStatusSplit,
		CrossClassSplit: true}
	if d := hand.Detail(); strings.Contains(d, "returns both 403 and 404") {
		t.Fatalf("unsupported status split asserted: %q", d)
	}
}
