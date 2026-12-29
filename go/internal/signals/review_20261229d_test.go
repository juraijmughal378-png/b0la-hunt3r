package signals

import (
	"strings"
	"testing"
)

// Fourth pass 2026-12-29d: values after access/activation/
// unlock/invite/pairing/totp/authenticator-code and
// derived/root/backup/vault-key labels were not redacted
// from signal fields although resetCode= beside them is.
func TestReview20261229dSecretLabelsRedacted(t *testing.T) {
	secret := strings.Repeat("aB3x", 8)
	for _, label := range []string{
		"accessCode", "activationCode", "unlockCode", "inviteCode",
		"pairingCode", "totpCode", "authenticatorCode",
		"derivedKey", "rootKey", "backupKey", "vaultKey",
		"connectionString",
	} {
		if got := cleanSignalField(label + "=" + secret); strings.Contains(got, secret) {
			t.Errorf("cleanSignalField(%s=...) leaked: %q", label, got)
		}
		if !signalSensitiveLabel(label) {
			t.Errorf("signalSensitiveLabel(%q) = false", label)
		}
	}
	for _, in := range []string{"statusCode=200", "countryCode=PK", "derivedKeyCount=3"} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}
}
