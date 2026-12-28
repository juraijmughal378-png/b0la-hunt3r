package safetypolicy

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 wave V: a double-percent-encoded
// sensitive parameter name (%2574oken) decoded only
// once in scanPairs, so secret_in_url missed it —
// while isDestructive already treats double-encoded
// spellings as naming the same route to a
// twice-decoding server. Names (and values, for the
// cross-host hash) decode repeatedly, bounded.
func TestReview20261228DoubleEncodedSecretParam(t *testing.T) {
	got := verdicts(Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/items?%2574oken=fake-secret-123", 200, ""),
	}, nil))
	if len(got[VerdictSecretInURL]) != 1 {
		t.Errorf("double-encoded token param: want 1 secret_in_url, got %+v", got)
	}
	// Positive controls: plain token still flags, an
	// ordinary double-encoded name does not.
	got = verdicts(Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/items?token=fake-secret-123&%2576iew=full", 200, ""),
	}, nil))
	if len(got[VerdictSecretInURL]) != 1 {
		t.Errorf("positive control: want exactly 1 secret_in_url, got %+v", got)
	}
}
