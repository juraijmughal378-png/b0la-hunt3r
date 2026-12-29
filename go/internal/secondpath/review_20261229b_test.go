package secondpath

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b (lane AA): an ID anchored under a
// secret-label collection (master-seed, recovery-phrase,
// hmac-key, deploy-key) is credential material, not an
// object family — the same rule session/token routes
// already get — but these labels invented a family.
func TestReview20261229bSecretLabelCollectionNotFamily(t *testing.T) {
	for _, collection := range []string{
		"master-seed", "recovery-phrase", "hmac-key",
		"deploy-key", "backup-seed", "seed-words",
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://lab.test/api/"+collection+"/42", 200, "", `{"id":42}`),
			ex("alice", "GET", "https://lab.test/api/"+collection+"/export", 200, "", `{"id":42}`),
		})
		if len(got) != 0 {
			t.Errorf("%s: got %+v, want no family", collection, got)
		}
	}
	// Positive control: an ordinary nested object still
	// inventories its second path.
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://lab.test/api/users/42", 200, "", `{"id":42}`),
		ex("alice", "GET", "https://lab.test/api/export", 200, "", `{"user":{"id":42}}`),
	})
	if len(got) != 1 || len(got[0].Paths) != 1 {
		t.Errorf("user nested: got %+v, want one family with export path", got)
	}
}
