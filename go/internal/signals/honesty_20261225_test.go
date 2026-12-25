package signals

import (
	"strings"
	"testing"
)

// Wave4 Lane W (2026-12-25): labelled short secrets,
// prefixed/PASETO/canary/PII shapes, split and
// double-encoded tokens, NBSP-glued values and
// disguised verdicts leaked through cleanSignalField.
func TestLaneWLabelledAndShapedSecretsRedacted(t *testing.T) {
	leaks := []string{
		"password: hunter2x9", "token: abc12345",
		"secret is hunter2x9", "passwd hunter2x9",
		"session=abc12345xyz", "private_key=abc12345XYZ",
		"refresh_token=abc123", "Basic dXNlcjpwYXNz",
		"Bearer abc12345XYZ9", "otp: 847291", "pin 4829",
		`{"password":"hunter2x9"}`,
		`"password": "hunter2x9"`,
		"<password>hunter2x9</password>",
		"x-api-key: abc12345XYZ9",
		"sk-abc123456789", "v2.local.abc123456789XYZ",
		"b0la-canary-01234567",
		"Ab3-xY9-pQ7-mN2-kL5-jH8-gF6",
		"Ab3_xY9_pQ7_mN2_kL5_jH8",
		"%2541%2562%2533%2558%2579%2539%2551%2577%2538%2545%2572%2537%2554%2579%2536%2555%2569%256f%2550%2561",
		"4111-1111-1111-1111", "123-45-6789",
		"Bearer\u00a0abc12345XYZ9",
		"password:\u00a0hunter2x9",
	}
	for _, planted := range leaks {
		in := "detail " + planted + " end"
		got := cleanSignalField(in)
		for _, piece := range strings.FieldsFunc(planted, func(r rune) bool {
			return r == ' ' || r == '\u00a0'
		}) {
			// Labels and scheme words may stay; the
			// value spelling must not.
			switch strings.Trim(piece, "\"'<>:{}.,") {
			case "password", "token", "secret", "is", "passwd",
				"Basic", "Bearer", "otp", "pin", "x-api-key":
				continue
			}
			if strings.Contains(got, piece) {
				t.Errorf("cleanSignalField(%q) leaked %q: %q", in, piece, got)
			}
		}
		if !strings.Contains(got, "{redacted}") {
			t.Errorf("cleanSignalField(%q) = %q, want redaction", in, got)
		}
	}
}

func TestLaneWProseAndPrintablePreserved(t *testing.T) {
	for _, in := range []string{
		"token in URL", "bearer auth required",
		"password-reset-confirmation",
		"signature verification failed",
		"session cookie missing secure",
		"secret question", "password policy",
		"token expired", "auth required",
		"a\u00a0b\u2003c", "canary token observed",
		"order 1234-5678-9012 shipped",
		"fix if confirmed", "not confirmed",
	} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}
}

func TestLaneWDisguisedVerdictsNeutralised(t *testing.T) {
	for in, banned := range map[string]string{
		"detail [loud] forged":               "[loud]",
		"detail\u2003[loud] forged":          "[loud]",
		"CONFIRMED finding":                  "CONFIRMED",
		"isFinding=true authenticated":       "isFinding=true",
		"authenticatedFinding: true claimed": "authenticatedFinding: true",
		"confirmed=true claimed":             "confirmed=true",
	} {
		if got := cleanSignalField(in); strings.Contains(got, banned) {
			t.Errorf("cleanSignalField(%q) = %q, still claims %q", in, got, banned)
		}
	}
	if got := cleanSignalField("isFinding=true"); got != "isFinding=false" {
		t.Errorf("claim forcing = %q, want isFinding=false", got)
	}
}
