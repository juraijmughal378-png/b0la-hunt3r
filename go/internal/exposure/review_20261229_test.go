package exposure

import "testing"

// Review 2026-12-29 (lane F): credential compounds the
// differ already masks (recovery/auth/backup codes) and
// key-material names (ssh/master/gpg key, wallet seed)
// were not sensitive-named here, so a served field under
// one of these names raised no sensitive_field finding.
func TestReview20261229CredentialCompoundsSensitive(t *testing.T) {
	for _, name := range []string{
		"sshKey", "masterKey", "gpgKey", "walletSeed",
		"verificationCode", "confirmationCode", "authCode",
		"recoveryCode", "backupCode", "oneTimeCode",
		"securityAnswer", "keyMaterial",
		"ssh_key", "master_key", "verification_code",
	} {
		if !IsSensitiveName(name) {
			t.Errorf("IsSensitiveName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{
		"author", "shipping", "secretary", "hashtag",
		"publicKey", "keyCount", "codeReview", "seedCount",
	} {
		if IsSensitiveName(name) {
			t.Errorf("IsSensitiveName(%q) = true, want false", name)
		}
	}
}
