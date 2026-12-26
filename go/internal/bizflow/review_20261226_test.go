package bizflow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-8 review (2026-12-26): math-bold/fullwidth flow
// tokens and price/quantity keys evaded judgement.
func TestReviewDisguisedFlowAndKeys(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/𝐜heckout", 200, `{"total":4999}`),
		ex("alice", "POST", "https://shop.example.test/api/ｃheckout", 200, `{"𝐩rice":4999}`),
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200, `{"𝐪ty":-2}`),
	})
	seen := verdicts(entries)
	if !seen[VerdictClientPriced] || !seen[VerdictNegativeQty] {
		t.Fatalf("disguised flow/keys missed: %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), "4999") {
			t.Fatalf("value leaked: %s", e.Detail())
		}
	}
}

// Math-bold identity twin must not split a repeat or
// fabricate distributed use; secret labels redact.
func TestReviewIdentityTwinAndLeaks(t *testing.T) {
	var exchanges []models.Exchange
	for i := 0; i < 3; i++ {
		exchanges = append(exchanges, ex("alice", "POST", "https://shop.example.test/api/coupon/redeem", 200, `{}`))
	}
	for i := 0; i < 2; i++ {
		exchanges = append(exchanges, ex("𝐚lice", "POST", "https://shop.example.test/api/coupon/redeem", 200, `{}`))
	}
	exchanges = append(exchanges,
		ex("whsec_0123456789abcdef", "POST", "https://shop.example.test/api/checkout", 200, `{}`),
		ex("password=hunter2secret", "POST", "https://shop.example.test/api/checkout", 200, `{}`))
	entries := Analyze(exchanges)
	seen := verdicts(entries)
	if !seen[VerdictRepeatedUse] || seen[VerdictDistributedUse] {
		t.Fatalf("math twin split/fabricated: %+v", entries)
	}
	for _, e := range entries {
		joined := strings.Join(e.Identities, " ") + " " + e.Detail()
		for _, leak := range []string{"whsec_", "hunter2secret"} {
			if strings.Contains(joined, leak) {
				t.Fatalf("leak %q in %q", leak, joined)
			}
		}
	}
}

// Punycode/unicode and inet_aton spellings of one host
// are one flow space: a repeat split across spellings
// still reaches the threshold.
func TestReviewHostSpellings(t *testing.T) {
	var exchanges []models.Exchange
	for i := 0; i < 3; i++ {
		exchanges = append(exchanges, ex("alice", "POST", "https://xn--mnchen-3ya.example/api/coupon/redeem", 200, `{}`))
	}
	for i := 0; i < 2; i++ {
		exchanges = append(exchanges, ex("alice", "POST", "https://münchen.example/api/coupon/redeem", 200, `{}`))
	}
	for i := 0; i < 3; i++ {
		exchanges = append(exchanges, ex("bob", "POST", "http://127.1/api/coupon/redeem", 200, `{}`))
	}
	for i := 0; i < 2; i++ {
		exchanges = append(exchanges, ex("bob", "POST", "http://localhost/api/coupon/redeem", 200, `{}`))
	}
	entries := Analyze(exchanges)
	repeated := 0
	for _, e := range entries {
		if e.Verdict == VerdictRepeatedUse {
			repeated++
		}
	}
	if repeated != 2 {
		t.Fatalf("host spellings split repeats: %+v", entries)
	}
}

// A hand-built entry must not claim repeated/distributed
// shapes its own counts refute, nor print negative or
// duplicate counts or secret-shaped fields.
func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{Host: "whsec_0123456789abcdef.example", Flow: "coupon",
		Template: "/api/usr_41/redeem", Method: "POST",
		Verdict: VerdictDistributedUse, Hits: -1,
		Identities: []string{"alice", "alice", ""}, Statuses: []int{200, 200}}
	d := e.Detail()
	for _, bad := range []string{"whsec_", "usr_41", "-1", "hit by 3 distinct", "200, 200"} {
		if strings.Contains(d, bad) {
			t.Fatalf("hand-built detail bad %q: %s", bad, d)
		}
	}
	e2 := Entry{Flow: "coupon", Template: "/api/coupon/redeem", Method: "POST",
		Verdict: VerdictRepeatedUse, Hits: 2, RetryShape: "varied",
		Identities: []string{"alice"}, Statuses: []int{200}}
	if strings.Contains(e2.Detail(), "hit 2 times by one identity") {
		t.Fatalf("repeated claim below threshold: %s", e2.Detail())
	}
	// Positive control: genuine distributed entry claims.
	e3 := Entry{Flow: "coupon", Template: "/api/coupon/redeem", Method: "POST",
		Verdict: VerdictDistributedUse, Hits: 5,
		Identities: []string{"a", "b", "c", "d", "e"}, Statuses: []int{200}}
	if !strings.Contains(e3.Detail(), "hit by 5 distinct identities") {
		t.Fatalf("genuine claim lost: %s", e3.Detail())
	}
}
