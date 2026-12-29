package reportlint

import (
	"strings"
	"testing"
)

// Third pass 2026-12-29c: credential assignments under
// reset/two-factor/security-code, mnemonic-phrase,
// private-exponent, pin-code and set-cookie labels (and
// passphrase/passcode/recovery-code kin) passed the gate
// clean although password= beside them errors.
func TestSecretLabelAssignmentsFlagged20261229c(t *testing.T) {
	secret := strings.Repeat("aB3x", 8)
	for _, label := range []string{
		"resetCode", "reset_code", "twoFactorCode", "securityCode",
		"mnemonicPhrase", "mnemonic", "privateExponent", "pinCode",
		"setCookie", "passphrase", "passcode", "recoveryCode",
		"backupCode", "confirmationCode", "verificationCode",
		"otpCode", "seedPhrase",
	} {
		doc := cleanDoc()
		doc.Body = label + "=" + secret
		if r := Lint(doc); r.Pass() || !r.HasCode(CodeSecretShaped) {
			t.Errorf("%s assignment passed gate: %v", label, codes(r))
		}
	}
	// Controls: redacted values and prose stay clean.
	for _, body := range []string{
		"resetCode=[redacted]", "securityCode: required",
		"passphrase policy is documented for operators.",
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
