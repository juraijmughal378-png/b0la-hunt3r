package bizflow

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 wave AO: flowOf maps pay/billing to
// the payment flow, but chain step tracking matched the
// literal token "payment" only, so a served /pay (or
// /billing) step with no earlier cart/checkout in the
// identity's trace never raised the step-skip signal the
// same trace raises via /payment.
func TestReview20261228cPaymentAliasStepSkip(t *testing.T) {
	skips := func(entries []Entry) []Entry {
		out := []Entry{}
		for _, e := range entries {
			if e.Verdict == VerdictStepSkip {
				out = append(out, e)
			}
		}
		return out
	}
	for _, path := range []string{"/api/pay", "/api/billing", "/api/payment"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://shop.example.test/api/cart", 200, `{}`),
			ex("bob", "POST", "https://shop.example.test"+path, 200, `{}`),
		})
		got := skips(entries)
		if len(got) != 1 || got[0].Step != "payment" ||
			len(got[0].Identities) != 1 || got[0].Identities[0] != "bob" {
			t.Errorf("%s: step-skips = %+v, want one payment skip by bob", path, got)
		}
	}
	// Positive control: an earlier step in bob's own trace
	// un-skips the alias step, exactly as for /payment.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://shop.example.test/api/cart", 200, `{}`),
		ex("bob", "GET", "https://shop.example.test/api/cart", 200, `{}`),
		ex("bob", "POST", "https://shop.example.test/api/pay", 200, `{}`),
	})
	if got := skips(entries); len(got) != 0 {
		t.Errorf("cart-then-pay flagged as skip: %+v", got)
	}
	// Positive control: the alias still inventories as the
	// payment money flow.
	found := false
	for _, e := range entries {
		if e.Flow == "payment" && e.Class == "money" && e.Template == "/api/pay" {
			found = true
		}
	}
	if !found {
		t.Errorf("pay flow inventory lost: %+v", entries)
	}
}
