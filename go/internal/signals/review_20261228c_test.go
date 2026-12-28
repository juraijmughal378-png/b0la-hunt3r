package signals

import (
	"strings"
	"testing"
)

// Third-pass review (2026-12-28, wave AO): the two-word
// label "signing key: …" redacted its value, but the
// compound spellings of the same label — signing_key,
// encryption-key, accessKey — matched no sensitive
// segment (neither half is sensitive alone), so a short
// labelled key reached the roll-up verbatim, spaced and
// glued alike. Planted values are synthetic test shapes
// too short to flag on shape alone.
func TestReview20261228cCompoundKeyLabelsRedacted(t *testing.T) {
	for _, in := range []string{
		"detail signing_key: abc12345xyz end",
		"detail encryption-key: abc12345xyz end",
		"detail master_key: abc12345xyz end",
		"detail shared_key: abc12345xyz end",
		"detail accessKey: abc12345xyz end",
		"detail signingKey: abc12345xyz end",
		"detail signing_key=abc12345xyz end",
		"detail encryptionKey=abc12345xyz end",
	} {
		got := cleanSignalField(in)
		if strings.Contains(got, "abc12345xyz") {
			t.Errorf("cleanSignalField(%q) = %q, leaked labelled key", in, got)
		}
		if !strings.Contains(got, "{redacted}") {
			t.Errorf("cleanSignalField(%q) = %q, want redaction", in, got)
		}
	}
}

func TestReview20261228cCompoundKeyPositiveControls(t *testing.T) {
	// A public key, a key identifier and key counts are
	// not secrets; words merely containing "key" and a
	// compound whose key segment does not name the value
	// stay byte-identical.
	for _, in := range []string{
		"public_key: abc12345xyz observed",
		"access_key_id: abc12345xyz observed",
		"signing_key_count: 123456 observed",
		"key_count: 123456 observed",
		"monkey: abc12345xyz observed",
		"keyboard: abc12345xyz observed",
		"GET /api/profile served 200",
	} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}
	// Already-covered spellings still redact.
	for _, in := range []string{
		"signing key: abc12345xyz",
		"password: hunter2x9",
		"private_key=abc12345xyz",
	} {
		got := cleanSignalField(in)
		if strings.Contains(got, "abc12345xyz") ||
			strings.Contains(got, "hunter2x9") {
			t.Errorf("existing labelled redaction regressed: %q -> %q", in, got)
		}
	}
}
