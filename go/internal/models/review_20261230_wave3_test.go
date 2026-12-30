package models

import (
	"strings"
	"testing"
)

// Wave3 2026-12-30: credential phrases in kept fields
// leaked when the value was single-quoted (YAML shape),
// the key was camelCase/underscore-prefixed
// (accessToken:, auth_token:), the key was otp/totp, or
// the scheme was Basic instead of Bearer.
func TestWave3CredentialPhraseSpellings(t *testing.T) {
	for _, in := range []string{
		"password: 'hunter2xyz'",
		"'password': 'hunter2xyz'",
		"accessToken: abc123xyz789",
		"auth_token: abc123xyz789",
		"refreshToken: abc123xyz789",
		"otp: 483920",
		"totp: 483920",
		"Authorization: Basic dXNlcjpwYXNzd29yZA==",
		"Basic dXNlcjpwYXNzd29yZA==",
	} {
		out := scrubTokenShapes(in)
		for _, secret := range []string{
			"hunter2xyz", "abc123xyz789", "483920",
			"dXNlcjpwYXNzd29yZA==",
		} {
			if strings.Contains(out, secret) {
				t.Errorf("scrubTokenShapes(%q) = %q, leaks %q",
					in, out, secret)
			}
		}
	}
	// Positive controls: ordinary prose stays readable.
	for _, in := range []string{
		"basic authentication is enabled",
		"author: alice123",
		"tokenizer: bert-base",
		"secretary: office",
		"passwordless login",
		"application/json",
	} {
		if out := scrubTokenShapes(in); out != in {
			t.Errorf("scrubTokenShapes(%q) = %q, want unchanged", in, out)
		}
	}
}

// Wave3 2026-12-30: a CSS-escaped marker spelling
// (\62 = 'b', \30 = '0', six-digit \000062) is the raw
// marker to any CSS reader and must mask like every
// other encoded spelling.
func TestWave3CSSMarkerSpelling(t *testing.T) {
	body := "0123456789abcdef0123456789abcdef"
	for _, in := range []string{
		`\62 0la-canary-` + body,
		`b\30 la-canary-` + body,
		`\0000620la-canary-` + body,
		`b0la-canary-\30 ` + body[1:],
	} {
		out := scrubMarkerField("x "+in+" y", "")
		if strings.Contains(out, body) ||
			!strings.Contains(out, "canary-sha256:") {
			t.Errorf("scrubMarkerField(%q) = %q, marker not masked",
				in, out)
		}
	}
	// Positive control: octal spelling still masks, and
	// benign backslash text stays readable.
	if out := scrubMarkerField(`b0la\055canary\055`+body, ""); !strings.Contains(out, "canary-sha256:") {
		t.Errorf("octal marker spelling no longer masked: %q", out)
	}
	if out := scrubMarkerField(`path C:\temp\notes`, ""); out != `path C:\temp\notes` {
		t.Errorf("benign backslash text mangled: %q", out)
	}
}
