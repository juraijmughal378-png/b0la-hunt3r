package bizflow

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 (lane F): money/identity flow
// vocabulary gaps — deposit / cashout / giftcard /
// topup endpoints and the login endpoint were not
// inventoried, so client-priced bodies and repetition
// on them raised nothing; book-now was not a booking.
func TestReview20261229FlowVocabulary(t *testing.T) {
	for _, tc := range []struct{ path, flow string }{
		{"/wallet/deposit", "transfer"},
		{"/wallet/cashout", "transfer"},
		{"/wallet/topup", "transfer"},
		{"/giftcard/redeem", "coupon"},
		{"/login", "login"},
		{"/signin", "login"},
		{"/book-now", "booking"},
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "POST", "https://lab.test"+tc.path, 200, `{}`),
		})
		found := false
		for _, e := range got {
			if e.Flow == tc.flow && e.Verdict == VerdictSensitiveFlow {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: got %+v, want %s sensitive flow", tc.path, got, tc.flow)
		}
	}
	// A client-priced deposit is loud like a priced checkout.
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "https://lab.test/wallet/deposit", 200,
			`{"amount":100}`),
	})
	found := false
	for _, e := range got {
		if e.Verdict == VerdictClientPriced {
			found = true
		}
	}
	if !found {
		t.Errorf("priced deposit: got %+v, want client-priced", got)
	}
	// Positive control: an ordinary route stays quiet.
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://lab.test/api/profile", 200, `{}`),
	}); len(got) != 0 {
		t.Errorf("profile flagged: %+v", got)
	}
}
