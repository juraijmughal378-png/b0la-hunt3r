package raceguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass, vocabulary: cashout/cash-out is
// the balance-moving synonym of withdraw/payout, but the
// race-token set did not know it, so a duplicated cashout
// success was not even inventoried.
func TestReview29bCashoutRaceToken(t *testing.T) {
	for _, path := range []string{"/api/cashout", "/api/cash-out", "/api/wallet/cashOut"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test"+path, 200, `{}`),
			ex("alice", "POST", "https://api.example.test"+path, 200, `{}`),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictDuplicateSuccess ||
			entries[0].MaxDuplicates != 2 {
			t.Errorf("%s duplicate cashout missed: %+v", path, entries)
		}
	}
	// Positive controls: an ordinary duplicated POST stays
	// uninventoried, and one cashout is no duplicate.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/api/notes", 200, `{}`),
		ex("alice", "POST", "https://api.example.test/api/notes", 200, `{}`),
	})
	if len(entries) != 0 {
		t.Errorf("ordinary duplicate invented: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/api/cashout", 200, `{}`),
	})
	for _, e := range entries {
		if e.Verdict == VerdictDuplicateSuccess {
			t.Errorf("single cashout called duplicate: %+v", entries)
		}
	}
}
