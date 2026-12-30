package negtest

import (
	"strings"
	"testing"
)

// Review 2026-12-30 (lane R): reportlint's credential-
// assignment labels grew on 2026-12-29c/d (reset/totp/
// access codes, mnemonic/seed phrases, derived/root/
// backup/vault keys, ...), but the descriptor guard
// here never got them. A request body carrying
// {"resetCode":"..."} therefore generated a suite with
// the value embedded verbatim in all three committed
// artefacts, although {"password":"..."} beside it is
// refused. The label sets must not drift apart.
func TestReview20261230DescriptorSecretLabelParity(t *testing.T) {
	secret := strings.Repeat("aB3x", 8) // fake fixture value
	for _, label := range []string{
		"resetCode", "reset_code", "twoFactorCode",
		"securityCode", "recoveryCode", "backupCode",
		"confirmationCode", "verificationCode", "otpCode",
		"accessCode", "activationCode", "unlockCode",
		"inviteCode", "pairingCode", "totpCode",
		"authenticatorCode", "mnemonicPhrase", "mnemonic",
		"seedPhrase", "privateExponent", "pinCode",
		"passcode", "setCookie", "derivedKey", "rootKey",
		"backupKey", "vaultKey", "encryptionKey",
		"appSecret",
	} {
		f := Finding{
			Method: "POST", URLTemplate: "/api/orders/{id}",
			ObjectID: "42", Owner: "alice", Attacker: "bob",
			RequestBody: `{"` + label + `":"` + secret + `"}`,
		}
		suite, err := Generate([]Finding{f}, Options{})
		if err == nil {
			t.Errorf("%s assignment generated a suite embedding the value", label)
			continue
		}
		if strings.Contains(err.Error(), secret) ||
			strings.Contains(suite.GoTest+suite.ShellScript+suite.Manifest, secret) {
			t.Errorf("%s refusal leaked the value", label)
		}
	}
	// Positive controls: redacted/dummy values and
	// non-credential code fields still generate.
	for _, body := range []string{
		`{"resetCode":"[redacted]"}`,
		`{"statusCode":200}`,
		`{"countryCode":"PK"}`,
		`{"derivedKeyCount":3}`,
		`{"note":"reset code policy documented"}`,
	} {
		f := Finding{
			Method: "POST", URLTemplate: "/api/orders/{id}",
			ObjectID: "42", Owner: "alice", Attacker: "bob",
			RequestBody: body,
		}
		if _, err := Generate([]Finding{f}, Options{}); err != nil {
			t.Errorf("control body %s refused: %v", body, err)
		}
	}
}
