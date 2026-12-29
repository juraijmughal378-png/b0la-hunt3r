package signals

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b (lane AA): secret-label variants with
// no trigger word (recoveryPhrase, masterSeed) served in a
// response raised no sensitive-field signal in the roll-up, and
// the value must never ride into any signal field.
func TestReview20261229bSecretLabelVariantsRollup(t *testing.T) {
	secret := strings.Repeat("Zx9Q", 6)
	got := Collect([]models.Exchange{
		ex("alice", "GET", "https://lab.test/api/me", 200,
			`{"id":42,"recoveryPhrase":"`+secret+`","masterSeed":"`+secret+`"}`),
	}, nil)
	found := false
	for _, s := range got {
		if s.Module == "fieldvis" {
			found = true
		}
		if strings.Contains(s.Module+s.Verdict+s.Subject+s.Detail, secret) {
			t.Errorf("signal echoes the secret value: %+v", s)
		}
	}
	if !found {
		t.Errorf("recoveryPhrase/masterSeed served: no fieldvis signal in %+v", got)
	}
	// Positive control: ordinary fields raise no fieldvis signal.
	got = Collect([]models.Exchange{
		ex("alice", "GET", "https://lab.test/api/me", 200,
			`{"id":42,"displayName":"Alice","seedCount":3}`),
	}, nil)
	for _, s := range got {
		if s.Module == "fieldvis" {
			t.Errorf("ordinary fields raised fieldvis: %+v", s)
		}
	}
}
