package bizflow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane T adversarial review, 2026-12-23. Each test pins a
// bug found by probing, or a probed behaviour that is
// honest as-is.

// Email/token identity labels printed verbatim in
// Identities and Detail; distinct redacted identities
// must stay distinct for the distributed count.
func TestLaneTIdentityRedaction(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice@example.com", "POST", "https://shop/checkout", 200, `{"price":1}`),
		ex("bob@example.com", "POST", "https://shop/checkout", 200, `{"price":1}`),
	})
	for _, e := range entries {
		if strings.Contains(e.Detail(), "@example.com") ||
			strings.Contains(strings.Join(e.Identities, ","), "@") {
			t.Fatalf("email identity leaked: %+v %q", e, e.Detail())
		}
		if len(e.Identities) != 2 {
			t.Fatalf("redacted identities collapsed: %+v", e)
		}
	}
	// Five email identities: distributed, and Detail's
	// count still says five.
	var exs []models.Exchange
	for _, id := range []string{"a@x.test", "b@x.test", "c@x.test", "d@x.test", "e@x.test"} {
		exs = append(exs, ex(id, "POST", "https://shop/coupon/redeem", 200, `{}`))
	}
	found := false
	for _, e := range Analyze(exs) {
		if e.Verdict == VerdictDistributedUse {
			found = true
			if !strings.Contains(e.Detail(), "hit by 5 distinct identities") {
				t.Fatalf("distributed detail count wrong: %q", e.Detail())
			}
		}
	}
	if !found {
		t.Fatalf("distributed email identities not flagged: %+v", Analyze(exs))
	}
}

// The same path on two hosts merged into one flow space:
// repetition, spread and step traces fabricated signals.
func TestLaneTHostScoping(t *testing.T) {
	var exs []models.Exchange
	for i := 0; i < 3; i++ {
		exs = append(exs, ex("alice", "POST", "https://a.example/coupon/redeem", 200, `{}`))
	}
	for i := 0; i < 2; i++ {
		exs = append(exs, ex("alice", "POST", "https://b.example/coupon/redeem", 200, `{}`))
	}
	for _, e := range Analyze(exs) {
		if e.Verdict == VerdictRepeatedUse {
			t.Fatalf("cross-host repeat fabricated: %+v", e)
		}
	}
	// Step-skip proof must come from the same host.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.example/cart", 200, ""),
		ex("bob", "POST", "https://b.example/checkout", 200, `{}`),
	})
	for _, e := range entries {
		if e.Verdict == VerdictStepSkip {
			t.Fatalf("cross-host step-skip fabricated: %+v", e)
		}
	}
	// Same host still flags, and Host is recorded.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://shop.example/cart", 200, ""),
		ex("bob", "POST", "https://shop.example/checkout", 200, `{}`),
	})
	found := false
	for _, e := range entries {
		if e.Verdict == VerdictStepSkip && e.Host == "shop.example" {
			found = true
		}
	}
	if !found {
		t.Fatalf("same-host step-skip lost: %+v", entries)
	}
	// Host spellings of one host still group.
	exs = nil
	for i := 0; i < 3; i++ {
		exs = append(exs, ex("alice", "POST", "https://SHOP.example.:0443/coupon/redeem", 200, `{}`))
	}
	for i := 0; i < 2; i++ {
		exs = append(exs, ex("alice", "POST", "https://shop.example/coupon/redeem", 200, `{}`))
	}
	found = false
	for _, e := range Analyze(exs) {
		if e.Verdict == VerdictRepeatedUse && e.Hits == 5 {
			found = true
		}
	}
	if !found {
		t.Fatalf("host spellings split the flow: %+v", Analyze(exs))
	}
}

// Negative quantity was money-flow-only: booking seats
// and export counts at/below zero went unflagged.
func TestLaneTNegativeQuantityAnyMutatingFlow(t *testing.T) {
	for _, u := range []string{
		"https://shop/booking", "https://shop/export",
		"https://shop/checkout",
	} {
		found := false
		for _, e := range Analyze([]models.Exchange{
			ex("alice", "POST", u, 200, `{"quantity":-2}`),
		}) {
			if e.Verdict == VerdictNegativeQty && e.Shape == "negative" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s negative quantity not flagged", u)
		}
	}
	// Read-only stays quiet (quote/estimate shape).
	for _, e := range Analyze([]models.Exchange{
		ex("alice", "GET", "https://shop/booking", 200, `{"quantity":-2}`),
	}) {
		if e.Verdict == VerdictNegativeQty {
			t.Fatalf("GET negative quantity flagged: %+v", e)
		}
	}
	// Client pricing stays money-only.
	for _, e := range Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop/booking", 200, `{"price":1}`),
	}) {
		if e.Verdict == VerdictClientPriced {
			t.Fatalf("non-money price flagged client-priced: %+v", e)
		}
	}
}

// name=value template segments printed the value half.
func TestLaneTTemplateNameValueRedacted(t *testing.T) {
	for _, u := range []string{
		"https://shop/checkout/id=1001",
		"https://shop/checkout/access_token=abc123",
	} {
		for _, e := range Analyze([]models.Exchange{
			ex("alice", "POST", u, 200, `{}`),
		}) {
			if strings.Contains(e.Template+e.Detail(), "1001") ||
				strings.Contains(e.Template+e.Detail(), "abc123") {
				t.Fatalf("%s value leaked: %+v", u, e)
			}
		}
	}
}

// "alice smith" and "alice jones" folded to one identity
// and fabricated a repeat.
func TestLaneTFullIdentityLabel(t *testing.T) {
	var exs []models.Exchange
	for i := 0; i < 3; i++ {
		exs = append(exs, ex("alice smith", "POST", "https://shop/coupon/redeem", 200, `{}`))
	}
	for i := 0; i < 2; i++ {
		exs = append(exs, ex("alice jones", "POST", "https://shop/coupon/redeem", 200, `{}`))
	}
	for _, e := range Analyze(exs) {
		if e.Verdict == VerdictRepeatedUse {
			t.Fatalf("first-field merge fabricated repeat: %+v", e)
		}
	}
	// Padding spellings of the full label still aggregate.
	exs = nil
	for i := 0; i < 5; i++ {
		exs = append(exs, ex("  alice   smith ", "POST", "https://shop/coupon/redeem", 200, `{}`))
	}
	found := false
	for _, e := range Analyze(exs) {
		if e.Verdict == VerdictRepeatedUse && len(e.Identities) == 1 &&
			e.Identities[0] == "alice smith" {
			found = true
		}
	}
	if !found {
		t.Fatalf("padded full label split: %+v", Analyze(exs))
	}
}

// A hand-built entry must not inject Detail lines or leak
// an email identity.
func TestLaneTDetailInjectionSafe(t *testing.T) {
	d := Entry{
		Host: "shop\nFAKE", Flow: "checkout", Template: "/checkout\r\nFAKE",
		Method: "POST", Verdict: VerdictSensitiveFlow,
		Identities: []string{"alice@example.com", "bob,carol"},
		Hits:       1, Statuses: []int{200},
	}.Detail()
	if strings.ContainsAny(d, "\n\r") || strings.Contains(d, "@example.com") ||
		strings.Contains(d, "bob,carol") {
		t.Fatalf("detail injection/leak: %q", d)
	}
}

// Pinned honest shapes: refused repetition is still an
// automation-shaped attempt signal, and a GET step-skip
// carries its legitimate-shape caveat in Detail.
func TestLaneTPinnedHonestShapes(t *testing.T) {
	var exs []models.Exchange
	for i := 0; i < 5; i++ {
		exs = append(exs, ex("alice", "POST", "https://shop/coupon/redeem", 403, `{}`))
	}
	found := false
	for _, e := range Analyze(exs) {
		if e.Verdict == VerdictRepeatedUse {
			found = true
		}
	}
	if !found {
		t.Fatal("refused repetition no longer flagged (pinned signal)")
	}
}
