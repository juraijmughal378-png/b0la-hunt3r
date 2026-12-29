package exposure

import "testing"

// Fourth pass 2026-12-29d: access/activation/unlock/
// invite/pairing/totp/authenticator codes and derived/
// root/backup/vault keys were not sensitive-named here
// although resetCode and the *_key family beside them are.
func TestReview20261229dSecretCompoundsSensitive(t *testing.T) {
	for _, name := range []string{
		"accessCode", "activationCode", "unlockCode", "inviteCode",
		"pairingCode", "totpCode", "authenticatorCode",
		"derivedKey", "rootKey", "backupKey", "vaultKey",
		"connectionString", "access_code", "derived_key",
	} {
		if !IsSensitiveName(name) {
			t.Errorf("IsSensitiveName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{
		"statusCode", "countryCode", "derivedCount",
		"accessCount", "inviteCount", "publicKey",
	} {
		if IsSensitiveName(name) {
			t.Errorf("IsSensitiveName(%q) = true, want false", name)
		}
	}
}
