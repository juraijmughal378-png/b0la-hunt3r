package differ

import (
	"strings"
	"testing"
)

// Review 2026-12-29b (lane AA): secret compounds with no
// trigger word (recoveryPhrase, masterSeed, seedWords,
// hmac/aes/pgp/deploy keys) leaked in JSON, text and XML
// shapes although neighbouring compounds are masked.
func TestReview20261229bSecretCompoundsMasked(t *testing.T) {
	secret := strings.Repeat("Zx9Q", 6)
	for _, body := range []string{
		`{"recoveryPhrase":"` + secret + `"}`,
		`{"masterSeed":"` + secret + `"}`,
		`{"backupSeed":"` + secret + `"}`,
		`{"seedWords":"` + secret + `"}`,
		`{"hmacKey":"` + secret + `"}`,
		`{"aesKey":"` + secret + `"}`,
		`{"pgpKey":"` + secret + `"}`,
		`{"deployKey":"` + secret + `"}`,
		"recovery_phrase=" + secret,
		"master_seed: " + secret,
		"hmac_key=" + secret,
		"<recoveryPhrase>" + secret + "</recoveryPhrase>",
		"<masterSeed>" + secret + "</masterSeed>",
	} {
		if got := NormalizeBody(body); strings.Contains(got, secret) {
			t.Errorf("NormalizeBody(%q) leaked the secret: %q", body, got)
		}
	}
	// Positive controls: metadata/content lookalikes stay.
	for _, body := range []string{
		`{"seedVariety":"heirloom"}`,
		`{"keyStyle":"modern"}`,
		`{"recoveryHint":"first pet"}`,
		`{"phraseBook":"travel"}`,
		`{"hmacAlgorithm":"sha256"}`,
	} {
		if got := NormalizeBody(body); got != body {
			t.Errorf("NormalizeBody(%q) = %q, want unchanged", body, got)
		}
	}
}
