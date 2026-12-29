package reportlint

import (
	"strings"
	"testing"
)

// Fourth pass 2026-12-29d: the next credential-label
// family — access/activation/unlock/invite/pairing codes,
// totp/authenticator codes and derived/root/backup/vault
// keys — passed the gate clean although resetCode= and
// password= beside them error.
func TestSecretLabelAssignmentsFlagged20261229d(t *testing.T) {
	secret := strings.Repeat("aB3x", 8)
	for _, label := range []string{
		"accessCode", "access_code", "activationCode", "unlockCode",
		"inviteCode", "pairingCode", "totpCode", "authenticatorCode",
		"derivedKey", "derived_key", "rootKey", "backupKey", "vaultKey",
	} {
		doc := cleanDoc()
		doc.Body = label + "=" + secret
		if r := Lint(doc); r.Pass() || !r.HasCode(CodeSecretShaped) {
			t.Errorf("%s assignment passed gate: %v", label, codes(r))
		}
	}
	for _, body := range []string{
		"accessCode=[redacted]", "statusCode=200", "countryCode=PK",
		"derivedKeyCount=3", "inviteCode policy is documented.",
	} {
		doc := cleanDoc()
		doc.Body = body
		if r := Lint(doc); r.HasCode(CodeSecretShaped) {
			t.Errorf("control %q flagged secret: %v", body, codes(r))
		}
	}
	if r := Lint(cleanDoc()); !r.Pass() {
		t.Errorf("clean control broke: %v", codes(r))
	}
}
