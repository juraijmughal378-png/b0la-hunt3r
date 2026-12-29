package differ

import (
	"strings"
	"testing"
)

// Review 2026-12-29 (lane F): a digit suffix on a secret
// label (password1, token2, apiKey1 — the spellings
// exposure/fieldvis already flag) leaked the value in
// JSON, text and XML shapes, and several credential
// compounds (confirmationCode, gpgKey, walletSeed,
// securityAnswer) were not masked at all.
func TestReview20261229DigitSuffixedSecretLabelsMasked(t *testing.T) {
	secret := "hunter2secret-value"
	for _, body := range []string{
		`{"password1":"` + secret + `"}`,
		`{"token2":"` + secret + `"}`,
		`{"secret123":"` + secret + `"}`,
		`{"apiKey1":"` + secret + `"}`,
		`{"passwd1":"` + secret + `"}`,
		`{"pwd1":"` + secret + `"}`,
		`{"authToken2":"` + secret + `"}`,
		`{"sessionId2":"` + secret + `"}`,
		`{"confirmationCode":"` + secret + `"}`,
		`{"gpgKey":"` + secret + `"}`,
		`{"walletSeed":"` + secret + `"}`,
		`{"privateSeed":"` + secret + `"}`,
		`{"securityAnswer":"` + secret + `"}`,
		`{"keyMaterial":"` + secret + `"}`,
		"password1=" + secret,
		"token2: " + secret,
		"confirmation_code=" + secret,
		"<password1>" + secret + "</password1>",
		"<confirmationCode>" + secret + "</confirmationCode>",
	} {
		if got := NormalizeBody(body); strings.Contains(got, secret) {
			t.Errorf("NormalizeBody(%q) leaked the secret: %q", body, got)
		}
	}
	// Positive controls: metadata/content lookalikes stay.
	for _, body := range []string{
		`{"tokenType":"Bearer"}`,
		`{"passwordHint":"first pet"}`,
		`{"secretQuestion":"first pet"}`,
		`{"oauth2":"enabled"}`,
		`{"sha256":"abc123"}`,
		`{"version2":"stable"}`,
	} {
		if got := NormalizeBody(body); got != body {
			t.Errorf("NormalizeBody(%q) = %q, want unchanged", body, got)
		}
	}
}
