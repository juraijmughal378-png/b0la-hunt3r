package safetypolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Third pass, vocabulary: backup/recovery code, seed-phrase,
// mnemonic and magic-link names are credentials like the code
// names added in the second pass, but a value under them in a
// URL was not secret_in_url.
func TestReview29cRecoveryAndSeedNamesSensitive(t *testing.T) {
	fake := strings.Join([]string{"fake", "value", "29"}, "-")
	for _, name := range []string{
		"backup_code", "recovery_code", "seed_phrase",
		"mnemonic", "magic_link", "reset_key",
	} {
		out := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.test/items?"+name+"="+fake, 200, ""),
		}, []string{"api.test"})
		if len(verdicts(out)[VerdictSecretInURL]) != 1 {
			t.Errorf("%s in URL not flagged: %+v", name, out)
		}
		for _, e := range out {
			if strings.Contains(e.Subject+e.Detail(), fake) {
				t.Errorf("%s value leaked: %+v", name, e)
			}
		}
	}
	// Controls: benign parameter quiet, known spelling flags.
	out := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/items?view=full", 200, ""),
	}, []string{"api.test"})
	if len(out) != 0 {
		t.Errorf("benign parameter flagged: %+v", out)
	}
	out = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/items?token="+fake, 200, ""),
	}, []string{"api.test"})
	if len(verdicts(out)[VerdictSecretInURL]) != 1 {
		t.Errorf("token control: %+v", out)
	}
}
