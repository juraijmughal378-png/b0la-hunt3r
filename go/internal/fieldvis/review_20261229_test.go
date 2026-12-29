package fieldvis

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 (lane F): encryption/signing keys and
// the credential-code compounds exposure/differ treat as
// secrets were not sensitive-named on the wire here.
func TestReview20261229CredentialCompoundsSensitive(t *testing.T) {
	for _, field := range []string{
		"encryptionKey", "signingKey", "sshKey", "masterKey",
		"gpgKey", "walletSeed", "verificationCode",
		"confirmationCode", "authCode", "recoveryCode",
		"backupCode", "oneTimeCode", "securityAnswer",
		"keyMaterial", "resetCode", "bearer",
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://lab.test/api/users/42", 200,
				`{"id":42,"`+field+`":"x"}`),
		})
		if len(got) != 1 || got[0].Verdict != VerdictSensitive {
			t.Errorf("field %q: got %+v, want sensitive verdict", field, got)
		}
	}
	// Positive control: an ordinary field stays uniform.
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://lab.test/api/users/42", 200,
			`{"id":42,"displayName":"Alice"}`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictUniform {
		t.Errorf("displayName: got %+v, want uniform", got)
	}
}
