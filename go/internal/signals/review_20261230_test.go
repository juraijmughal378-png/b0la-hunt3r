package signals

import (
	"strings"
	"testing"
)

// Review 2026-12-30 (lane J): seed/recovery-phrase,
// verification/auth/mfa/pass-code, ssh/gpg/tls-key and
// secret/security-answer labels named no sensitive
// segment the boundary recognised (the sensitive word
// is the modifier, not the head noun, or neither half
// is sensitive alone), so a short labelled value
// reached the roll-up verbatim in glued, colon and
// bare spellings alike — although the snake_case
// spellings of some (secret_answer, private_seed)
// already redacted. Planted value is a synthetic test
// shape too short to flag on shape alone.
func TestReview20261230SeedCodeKeyAnswerLabelsRedacted(t *testing.T) {
	secret := "hunter2x9"
	for _, label := range []string{
		"seedPhrase", "recoveryPhrase", "walletSeed",
		"masterSeed", "privateSeed", "seed_phrase",
		"verificationCode", "confirmationCode", "mfaCode",
		"authCode", "passcode", "verification_code",
		"sshKey", "ssh_key", "gpgKey", "tlsKey",
		"secretAnswer", "securityAnswer",
	} {
		for _, in := range []string{
			label + "=" + secret,
			label + ": " + secret,
			label + " " + secret,
		} {
			if got := cleanSignalField("detail " + in + " end"); strings.Contains(got, secret) {
				t.Errorf("cleanSignalField(%q) = %q, leaked labelled value", in, got)
			}
		}
		if !signalSensitiveLabel(label) {
			t.Errorf("signalSensitiveLabel(%q) = false", label)
		}
	}
	// Positive controls: counts, status/country codes, a
	// public key and stoplist prose after a label are
	// not secrets and stay byte-identical.
	for _, in := range []string{
		"seedCount=3",
		"seedPhraseCount=3",
		"answerCount: 123456 observed",
		"statusCode=200",
		"countryCode=PK",
		"public_key: abc12345xyz observed",
		"tokenCount: 123456 observed",
		"seedPhrase observed in response",
		"GET /api/profile served 200",
	} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}
	// Already-covered spellings still redact.
	for _, in := range []string{
		"password: hunter2x9",
		"mnemonicPhrase=hunter2x9",
		"resetCode=hunter2x9",
		"signing_key: abc12345xyz",
	} {
		if got := cleanSignalField(in); strings.Contains(got, secret) ||
			strings.Contains(got, "abc12345xyz") {
			t.Errorf("existing labelled redaction regressed: %q -> %q", in, got)
		}
	}
}
