package fieldvis

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Fourth pass 2026-12-29d: access/activation/unlock/
// invite/pairing/totp/authenticator codes and derived/
// root/backup/vault keys were not sensitive-named on the
// wire here although resetCode beside them is.
func TestReview20261229dSecretCompoundsSensitive(t *testing.T) {
	for _, field := range []string{
		"accessCode", "activationCode", "unlockCode", "inviteCode",
		"pairingCode", "totpCode", "authenticatorCode",
		"derivedKey", "rootKey", "backupKey", "vaultKey",
		"connectionString",
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://lab.test/api/users/42", 200,
				`{"id":42,"`+field+`":"x"}`),
		})
		if len(got) != 1 || got[0].Verdict != VerdictSensitive {
			t.Errorf("field %q: got %+v, want sensitive verdict", field, got)
		}
	}
	for _, field := range []string{"displayName", "statusCode", "derivedCount"} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://lab.test/api/users/42", 200,
				`{"id":42,"`+field+`":"x"}`),
		})
		if len(got) != 1 || got[0].Verdict != VerdictUniform {
			t.Errorf("field %q: got %+v, want uniform", field, got)
		}
	}
}
