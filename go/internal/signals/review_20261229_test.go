package signals

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 (lane F): the roll-up must surface
// the newly inventoried privileged vocabulary and
// money flows (adminpath staff routes, bizflow deposit)
// instead of silently dropping them.
func TestReview20261229RollupNewVocabulary(t *testing.T) {
	got := Collect([]models.Exchange{
		ex("alice", "GET", "https://lab.test/staff/users", 200, `{"ok":true}`),
		ex("alice", "POST", "https://lab.test/wallet/deposit", 200, `{"ok":true}`),
	}, nil)
	modules := map[string]bool{}
	for _, s := range got {
		modules[s.Module] = true
	}
	if !modules["adminpath"] {
		t.Errorf("staff route missing from roll-up: %+v", got)
	}
	if !modules["bizflow"] {
		t.Errorf("deposit flow missing from roll-up: %+v", got)
	}
}
