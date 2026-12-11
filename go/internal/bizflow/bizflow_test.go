package bizflow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, reqBody string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url,
		Status: status, RequestBody: reqBody}
}

func verdicts(entries []Entry) map[string]bool {
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
	}
	return seen
}

func TestCheckoutInventoryOnly(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200, `{}`),
	})
	seen := verdicts(entries)
	if !seen[VerdictSensitiveFlow] || len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	if entries[0].Flow != "checkout" || entries[0].Class != "money" {
		t.Fatalf("flow/class wrong: %+v", entries[0])
	}
}

func TestClientPricedCheckout(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200,
			`{"items": ["a"], "total": 4999, "currency": "USD"}`),
	})
	seen := verdicts(entries)
	if !seen[VerdictClientPriced] {
		t.Fatalf("entries=%+v", entries)
	}
	// Field name only; the amount must never be recorded.
	for _, e := range entries {
		if strings.Contains(e.Detail(), "4999") || strings.Contains(e.Detail(), "USD") {
			t.Fatalf("value leaked: %s", e.Detail())
		}
	}
	// A price key on a non-money flow is not client-priced.
	other := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/review", 200,
			`{"total": 5, "text": "great"}`),
	})
	if verdicts(other)[VerdictClientPriced] {
		t.Fatalf("non-money flow flagged priced: %+v", other)
	}
}

func TestNegativeQuantity(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200,
			`{"items": [{"sku": "x", "quantity": -5}]}`),
	})
	seen := verdicts(entries)
	if !seen[VerdictNegativeQty] {
		t.Fatalf("entries=%+v", entries)
	}
	for _, e := range entries {
		if e.Verdict == VerdictNegativeQty {
			if e.Field != "quantity" || e.Shape != "negative" {
				t.Fatalf("field/shape wrong: %+v", e)
			}
			if strings.Contains(e.Detail(), "-5") {
				t.Fatalf("literal value leaked: %s", e.Detail())
			}
		}
	}
	zero := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200,
			`{"qty": 0}`),
	})
	found := false
	for _, e := range zero {
		if e.Verdict == VerdictNegativeQty && e.Shape == "zero" {
			found = true
		}
	}
	if !found {
		t.Fatalf("zero quantity not flagged: %+v", zero)
	}
	positive := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200,
			`{"quantity": 2}`),
	})
	if verdicts(positive)[VerdictNegativeQty] {
		t.Fatalf("positive quantity flagged: %+v", positive)
	}
}

func TestClientPricedRequiresMutatingMethod(t *testing.T) {
	// A GET estimate endpoint legitimately accepts a
	// price-shaped key to calculate, not to charge.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://shop.example.test/api/checkout/estimate", 200,
			`{"total": 4999}`),
	})
	if len(entries) == 0 {
		t.Fatal("GET checkout produced no inventory entry")
	}
	for _, e := range entries {
		if e.Verdict == VerdictClientPriced {
			t.Fatalf("GET estimate flagged priced: %+v", entries)
		}
	}
	// Same shape on POST is priced.
	posted := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200,
			`{"total": 4999}`),
	})
	if !verdicts(posted)[VerdictClientPriced] {
		t.Fatalf("POST checkout not flagged priced: %+v", posted)
	}
}

func TestRepeatedUseRetryShape(t *testing.T) {
	identical := []models.Exchange{}
	for i := 0; i < 5; i++ {
		identical = append(identical,
			ex("alice", "POST", "https://shop.example.test/api/coupon/redeem", 200,
				`{"code": "WELCOME10"}`))
	}
	for _, e := range Analyze(identical) {
		if e.Verdict == VerdictRepeatedUse && e.RetryShape != "identical" {
			t.Fatalf("identical bodies not noted: %+v", e)
		}
	}
	varied := []models.Exchange{}
	for i := 0; i < 5; i++ {
		varied = append(varied,
			ex("alice", "POST", "https://shop.example.test/api/coupon/redeem", 200,
				`{"code": "WELCOME`+string(rune('0'+i))+`"}`))
	}
	found := false
	for _, e := range Analyze(varied) {
		if e.Verdict == VerdictRepeatedUse {
			found = true
			if e.RetryShape != "varied" {
				t.Fatalf("varied bodies not noted: %+v", e)
			}
			if strings.Contains(e.Detail(), "WELCOME") {
				t.Fatalf("coupon code leaked: %s", e.Detail())
			}
		}
	}
	if !found {
		t.Fatalf("varied repeated use not flagged")
	}
}

func TestDistributedUse(t *testing.T) {
	// Five distinct identities, one hit each: no single
	// identity reaches the repeat threshold, but the
	// spread is the distributed shape.
	exchanges := []models.Exchange{}
	for i := 0; i < 5; i++ {
		exchanges = append(exchanges,
			ex("user"+string(rune('a'+i)), "POST",
				"https://shop.example.test/api/coupon/redeem", 200,
				`{"code": "WELCOME10"}`))
	}
	entries := Analyze(exchanges)
	found := false
	for _, e := range entries {
		if e.Verdict == VerdictDistributedUse {
			found = true
			if len(e.Identities) != 5 {
				t.Fatalf("identities wrong: %+v", e)
			}
			if strings.Contains(e.Detail(), "WELCOME10") {
				t.Fatalf("coupon code leaked: %s", e.Detail())
			}
		}
		if e.Verdict == VerdictRepeatedUse {
			t.Fatalf("no identity repeated, yet repeated-use fired: %+v", e)
		}
	}
	if !found {
		t.Fatalf("distributed use not flagged: %+v", entries)
	}
	// Four identities stay below the threshold.
	four := []models.Exchange{}
	for i := 0; i < 4; i++ {
		four = append(four,
			ex("user"+string(rune('a'+i)), "POST",
				"https://shop.example.test/api/coupon/redeem", 200, `{}`))
	}
	if verdicts(Analyze(four))[VerdictDistributedUse] {
		t.Fatalf("below-threshold distribution flagged")
	}
	// One identity hitting the repeat threshold reports
	// repeated use, not distributed use.
	repeated := []models.Exchange{}
	for i := 0; i < 5; i++ {
		repeated = append(repeated,
			ex("alice", "POST", "https://shop.example.test/api/coupon/redeem", 200, `{}`))
	}
	seen := verdicts(Analyze(repeated))
	if !seen[VerdictRepeatedUse] || seen[VerdictDistributedUse] {
		t.Fatalf("repeated identity misclassified: %+v", Analyze(repeated))
	}
}

func TestRepeatedCouponUse(t *testing.T) {
	exchanges := []models.Exchange{}
	for i := 0; i < 5; i++ {
		exchanges = append(exchanges,
			ex("alice", "POST", "https://shop.example.test/api/coupon/redeem", 200,
				`{"code": "WELCOME10"}`))
	}
	// One more by another identity: below threshold, no entry for bob.
	exchanges = append(exchanges,
		ex("bob", "POST", "https://shop.example.test/api/coupon/redeem", 200,
			`{"code": "WELCOME10"}`))
	entries := Analyze(exchanges)
	found := false
	for _, e := range entries {
		if e.Verdict == VerdictRepeatedUse {
			found = true
			if e.Hits != 5 || len(e.Identities) != 1 || e.Identities[0] != "alice" {
				t.Fatalf("repeat entry wrong: %+v", e)
			}
			if strings.Contains(e.Detail(), "WELCOME10") {
				t.Fatalf("coupon code leaked: %s", e.Detail())
			}
		}
	}
	if !found {
		t.Fatalf("repeated use not flagged: %+v", entries)
	}
	// Four hits stay below the threshold.
	four := []models.Exchange{}
	for i := 0; i < 4; i++ {
		four = append(four,
			ex("alice", "POST", "https://shop.example.test/api/coupon/redeem", 200, `{}`))
	}
	if verdicts(Analyze(four))[VerdictRepeatedUse] {
		t.Fatalf("below-threshold flagged")
	}
}

func TestStepSkipPurchase(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Alice walks the whole chain.
		ex("alice", "POST", "https://shop.example.test/api/cart", 200, `{}`),
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200, `{}`),
		ex("alice", "POST", "https://shop.example.test/api/payment", 200, `{}`),
		ex("alice", "POST", "https://shop.example.test/api/confirm", 200, `{}`),
		// Bob jumps straight to payment.
		ex("bob", "POST", "https://shop.example.test/api/payment", 200, `{}`),
	})
	found := false
	for _, e := range entries {
		if e.Verdict == VerdictStepSkip {
			found = true
			if e.Step != "payment" || e.Identities[0] != "bob" {
				t.Fatalf("step-skip entry wrong: %+v", e)
			}
			if e.Template != "/api/payment" || e.Method != "POST" {
				t.Fatalf("step-skip template/method wrong: %+v", e)
			}
		}
	}
	if !found {
		t.Fatalf("step skip not flagged: %+v", entries)
	}
	// No earlier step anywhere in the recording: no signal.
	alone := Analyze([]models.Exchange{
		ex("bob", "POST", "https://shop.example.test/api/payment", 200, `{}`),
	})
	if verdicts(alone)[VerdictStepSkip] {
		t.Fatalf("unproven step skip flagged: %+v", alone)
	}
}

func TestStepSkipReset(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/forgot-password", 200, `{}`),
		ex("bob", "POST", "https://shop.example.test/api/reset-password", 200, `{}`),
	})
	found := false
	for _, e := range entries {
		if e.Verdict == VerdictStepSkip && e.Flow == "password-reset" {
			found = true
			if e.Class != "identity" {
				t.Fatalf("class wrong: %+v", e)
			}
		}
	}
	if !found {
		t.Fatalf("reset step skip not flagged: %+v", entries)
	}
}

func TestTokenSplitNoSubstringMatch(t *testing.T) {
	// "compromise" contains "promo" as a substring but
	// is not the promo token; "promotions" is a
	// different token too.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://shop.example.test/api/compromise/report", 200, `{}`),
		ex("alice", "GET", "https://shop.example.test/api/promotions/list", 200, `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("substring match flagged: %+v", entries)
	}
	// Hyphenated segments split: forgot-password is the
	// password-reset flow.
	hyphen := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/forgot-password", 200, `{}`),
	})
	if len(hyphen) != 1 || hyphen[0].Flow != "password-reset" {
		t.Fatalf("hyphen token missed: %+v", hyphen)
	}
}

func TestSortingLoudestFirst(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200,
			`{"total": 100, "quantity": -1}`),
		ex("alice", "GET", "https://shop.example.test/api/export", 200, `{}`),
	})
	if len(entries) < 3 {
		t.Fatalf("entries=%+v", entries)
	}
	if entries[0].Verdict != VerdictClientPriced || entries[1].Verdict != VerdictNegativeQty {
		t.Fatalf("order wrong: %+v", entries)
	}
}
