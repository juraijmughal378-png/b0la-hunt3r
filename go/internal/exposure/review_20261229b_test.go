package exposure

import "testing"

// Review 2026-12-29b (lane AA): secret compounds with no
// trigger word and the *_key family the differ masks
// (recoveryPhrase, masterSeed, hmacKey, sharedKey,
// accountKey, …) were not sensitive-named here.
func TestReview20261229bSecretCompoundsSensitive(t *testing.T) {
	for _, name := range []string{
		"recoveryPhrase", "backupPhrase", "masterSeed",
		"backupSeed", "seedWords", "hmacKey", "aesKey",
		"pgpKey", "deployKey", "preSharedKey", "sharedKey",
		"accountKey", "clientKey", "authKey", "recoveryKey",
		"decryptionKey", "licenseKey", "webhookKey",
		"appKey", "consumerKey", "activationKey",
		"recovery_phrase", "master_seed", "hmac_key",
	} {
		if !IsSensitiveName(name) {
			t.Errorf("IsSensitiveName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{
		"seedCount", "keyCount", "recoveryHint",
		"phraseCount", "hmacAlgorithm", "deployCount",
		"author", "publicKey",
	} {
		if IsSensitiveName(name) {
			t.Errorf("IsSensitiveName(%q) = true, want false", name)
		}
	}
}
