package adminpath

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b (lane AA): credential-store and
// impersonation routes (vault, credentials, secrets,
// impersonate, sudo) served successes with no refusal
// and were not inventoried as privileged territory.
func TestReview20261229bSecretStoreAndImpersonationRoutes(t *testing.T) {
	for _, path := range []string{
		"/vault/keys", "/credentials/users", "/secrets/users",
		"/impersonate/users", "/sudo/users",
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://lab.test"+path, 200),
		})
		if len(got) != 1 || got[0].Verdict != VerdictOpen {
			t.Errorf("%s: got %+v, want one open privileged route", path, got)
		}
	}
	// Positive controls: near-miss spellings stay quiet and
	// a refusal still reads refused.
	for _, path := range []string{
		"/secretary/users", "/vaulted/ceilings", "/secret-recipe/users",
	} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://lab.test"+path, 200),
		}); len(got) != 0 {
			t.Errorf("%s flagged: %+v", path, got)
		}
	}
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://lab.test/vault/keys", 403),
	})
	if len(got) != 1 || got[0].Verdict != VerdictRefused {
		t.Errorf("vault 403: got %+v, want refused", got)
	}
}
