package differ

import (
	"strings"
	"testing"
)

// Third pass 2026-12-29c: reset/two-factor codes,
// private exponents and (in text/XML shapes) mnemonic
// phrases, pin codes and set-cookie values leaked beside
// the neighbouring credential compounds already masked.
func TestReview20261229cSecretLabelsMasked(t *testing.T) {
	secret := strings.Repeat("aB3x", 8)
	for _, body := range []string{
		`{"resetCode":"` + secret + `"}`,
		`{"twoFactorCode":"` + secret + `"}`,
		`{"privateExponent":"` + secret + `"}`,
		`{"mnemonicPhrase":"` + secret + `"}`,
		`{"pinCode":"` + secret + `"}`,
		`{"setCookie":"` + secret + `"}`,
		"reset_code=" + secret,
		"two_factor_code=" + secret,
		"private_exponent=" + secret,
		"mnemonic_phrase=" + secret,
		"mnemonicPhrase=" + secret,
		"pin_code=" + secret,
		"pinCode=" + secret,
		"set_cookie=" + secret,
		"setCookie: " + secret,
		"<resetCode>" + secret + "</resetCode>",
		"<mnemonicPhrase>" + secret + "</mnemonicPhrase>",
		"<pinCode>" + secret + "</pinCode>",
	} {
		if got := NormalizeBody(body); strings.Contains(got, secret) {
			t.Errorf("NormalizeBody(%q) leaked the secret: %q", body, got)
		}
	}
	// Controls: metadata/content lookalikes stay.
	for _, body := range []string{
		`{"resetHint":"first pet"}`,
		`{"cookiePolicy":"strict"}`,
		`{"twoFactorMethod":"totp"}`,
	} {
		if got := NormalizeBody(body); got != body {
			t.Errorf("NormalizeBody(%q) = %q, want unchanged", body, got)
		}
	}
}
