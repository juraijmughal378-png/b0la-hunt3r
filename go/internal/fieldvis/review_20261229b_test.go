package fieldvis

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b (lane AA): secret compounds with no
// trigger word and the *_key family exposure/differ treat
// as secrets were not sensitive-named on the wire here.
func TestReview20261229bSecretCompoundsSensitive(t *testing.T) {
	for _, field := range []string{
		"recoveryPhrase", "backupPhrase", "masterSeed",
		"backupSeed", "seedWords", "hmacKey", "aesKey",
		"pgpKey", "deployKey", "preSharedKey", "sharedKey",
		"accountKey", "clientKey", "authKey", "recoveryKey",
		"decryptionKey", "licenseKey", "webhookKey",
		"appKey", "consumerKey", "activationKey",
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://lab.test/api/users/42", 200,
				`{"id":42,"`+field+`":"x"}`),
		})
		if len(got) != 1 || got[0].Verdict != VerdictSensitive {
			t.Errorf("field %q: got %+v, want sensitive verdict", field, got)
		}
	}
	// Positive controls: metadata lookalikes stay uniform.
	for _, field := range []string{"displayName", "seedCount", "recoveryHint"} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://lab.test/api/users/42", 200,
				`{"id":42,"`+field+`":"x"}`),
		})
		if len(got) != 1 || got[0].Verdict != VerdictUniform {
			t.Errorf("field %q: got %+v, want uniform", field, got)
		}
	}
}
