package raceguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Third pass, vocabulary: plural and booking spellings of the
// same one-time/scarcity operations (coupons, vouchers,
// reservations, bookings) were not race-prone tokens, so a
// duplicate success on them inventoried nothing.
func TestReview29cPluralAndBookingRaceTokens(t *testing.T) {
	dup := func(path string) []models.Exchange {
		url := "https://api.example.test" + path
		return []models.Exchange{
			ex("alice", "POST", url, 200, `{"id":1}`),
			ex("alice", "POST", url, 200, `{"id":1}`),
		}
	}
	for _, path := range []string{
		"/api/coupons", "/api/vouchers", "/api/reservations",
		"/api/bookings", "/api/refunds", "/api/withdrawals",
	} {
		if entries := Analyze(dup(path)); len(entries) == 0 {
			t.Errorf("%s not race-prone", path)
		}
	}
	// Controls: ordinary routes and the excluded "like" stay quiet.
	for _, path := range []string{"/api/notes", "/api/like", "/api/likely"} {
		if entries := Analyze(dup(path)); len(entries) != 0 {
			t.Errorf("%s invented: %+v", path, entries)
		}
	}
}
