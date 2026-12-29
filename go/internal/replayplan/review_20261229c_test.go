package replayplan

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Third pass, vocabulary: biometric/FIDO auth segments drafted
// write checks, and a passphrase/seed-phrase query value rode
// verbatim into the saved draft plan.
func TestReview29cBiometricAuthAndPassphraseStrip(t *testing.T) {
	for _, seg := range []string{
		"biometric", "fido2", "face-id", "touch-id", "yubikey",
	} {
		checks := Draft([]models.Exchange{
			owner("GET", "https://lab.example/"+seg+"/42"),
		}, "alice")
		if len(checks) != 0 {
			t.Errorf("/%s/42 drafted %d checks", seg, len(checks))
		}
	}
	fake := strings.Join([]string{"fake", "phrase", "29"}, "-")
	for _, param := range []string{"passphrase", "seed_phrase", "mnemonic"} {
		checks := Draft([]models.Exchange{
			owner("GET", "https://lab.example/notes/42?"+param+"="+fake+"&view=full"),
		}, "alice")
		if len(checks) != 4 {
			t.Fatalf("%s drafted %d checks", param, len(checks))
		}
		for _, c := range checks {
			if strings.Contains(c.ReadURL+c.WriteURL, fake) {
				t.Errorf("%s value leaked into draft: %+v", param, c)
			}
		}
	}
	// Control: ordinary object route still drafts.
	if checks := Draft([]models.Exchange{
		owner("GET", "https://lab.example/notes/42"),
	}, "alice"); len(checks) != 4 {
		t.Errorf("notes control drafted %d", len(checks))
	}
}
