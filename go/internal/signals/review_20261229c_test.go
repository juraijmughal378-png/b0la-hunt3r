package signals

import (
	"strings"
	"testing"
)

// Third pass 2026-12-29c: values after reset/two-factor/
// security-code, mnemonic-phrase, private-exponent,
// pin-code and set-cookie labels were not redacted from
// signal fields although password= beside them is.
func TestReview20261229cSecretLabelsRedacted(t *testing.T) {
	secret := strings.Repeat("aB3x", 8)
	for _, label := range []string{
		"resetCode", "twoFactorCode", "securityCode",
		"mnemonicPhrase", "privateExponent", "pinCode",
		"setCookie", "recoveryCode", "backupCode",
	} {
		if got := cleanSignalField(label + "=" + secret); strings.Contains(got, secret) {
			t.Errorf("cleanSignalField(%s=...) leaked: %q", label, got)
		}
		if !signalSensitiveLabel(label) {
			t.Errorf("signalSensitiveLabel(%q) = false", label)
		}
	}
	// Controls: ordinary labels stay prose.
	for _, in := range []string{"statusCode=200", "countryCode=PK", "resetHint=pet"} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}
}
