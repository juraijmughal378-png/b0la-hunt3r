package differ

import (
	"strings"
	"testing"
)

// Fourth pass 2026-12-29d: access/activation/unlock/
// invite/pairing/totp/authenticator codes and derived/
// root/backup/vault keys leaked in JSON, text and XML
// shapes beside the credential compounds already masked.
func TestReview20261229dSecretLabelsMasked(t *testing.T) {
	secret := strings.Repeat("aB3x", 8)
	for _, body := range []string{
		`{"accessCode":"` + secret + `"}`,
		`{"activationCode":"` + secret + `"}`,
		`{"unlockCode":"` + secret + `"}`,
		`{"inviteCode":"` + secret + `"}`,
		`{"pairingCode":"` + secret + `"}`,
		`{"totpCode":"` + secret + `"}`,
		`{"authenticatorCode":"` + secret + `"}`,
		`{"derivedKey":"` + secret + `"}`,
		`{"rootKey":"` + secret + `"}`,
		`{"backupKey":"` + secret + `"}`,
		`{"vaultKey":"` + secret + `"}`,
		"access_code=" + secret,
		"derived_key=" + secret,
		"connectionString=" + secret,
		"<accessCode>" + secret + "</accessCode>",
		"<derivedKey>" + secret + "</derivedKey>",
	} {
		if got := NormalizeBody(body); strings.Contains(got, secret) {
			t.Errorf("NormalizeBody(%q) leaked the secret: %q", body, got)
		}
	}
	for _, body := range []string{
		`{"statusCode":200}`,
		`{"countryCode":"PK"}`,
		`{"inviteHint":"first pet"}`,
	} {
		if got := NormalizeBody(body); got != body {
			t.Errorf("NormalizeBody(%q) = %q, want unchanged", body, got)
		}
	}
}
