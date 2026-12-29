package bizflow

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b (lane AA): client-priced label
// variants (grandTotal, totalAmount, amountDue, …) on a
// money flow raised no client-priced entry although the
// bare price/total/amount spellings do.
func TestReview20261229bClientPricedLabelVariants(t *testing.T) {
	for _, key := range []string{
		"grandTotal", "totalAmount", "amountDue", "orderTotal",
		"finalPrice", "netAmount", "grossAmount", "balanceDue",
		"chargeAmount", "payableAmount", "grand_total",
		"total_amount", "amount_due",
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "POST", "https://lab.test/checkout", 200,
				`{"`+key+`":100}`),
		})
		found := false
		for _, e := range got {
			if e.Verdict == VerdictClientPriced {
				found = true
			}
		}
		if !found {
			t.Errorf("key %q: got %+v, want client-priced", key, got)
		}
	}
	// Positive controls: pinned lookalikes stay quiet.
	for _, key := range []string{"totalPrice", "unit_price", "priceNote"} {
		got := Analyze([]models.Exchange{
			ex("alice", "POST", "https://lab.test/checkout", 200,
				`{"`+key+`":100}`),
		})
		for _, e := range got {
			if e.Verdict == VerdictClientPriced {
				t.Errorf("key %q flagged client-priced: %+v", key, got)
			}
		}
	}
}
