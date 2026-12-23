package clientreport

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Wave 4C: scrub's regex gates must never skip a redaction.
// scrubReference is the ungated chain, verbatim; any gate
// that wrongly answers "absent" shows up as a mismatch.
func scrubReference(s string) string {
	s = strings.Map(func(r rune) rune {
		if (r < 0x20 && r != '\n' && r != '\r' && r != '\t') || r == 0x7f ||
			(r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) ||
			(r >= 0x2066 && r <= 0x2069) || r == 0xfeff {
			return -1
		}
		return r
	}, s)
	s = pemRe.ReplaceAllString(s, "[redacted-private-key]")
	s = replay.MaskCanaries(s)
	s = markerVariantRe.ReplaceAllString(s, "[redacted-marker]")
	s = headerRe.ReplaceAllString(s, "$1$2[redacted]")
	s = bearerRe.ReplaceAllString(s, "Bearer [redacted]")
	s = bearerShortRe.ReplaceAllStringFunc(s, func(m string) string {
		parts := strings.Fields(m)
		if len(parts) == 2 && credentialShaped(parts[1]) {
			return "Bearer [redacted]"
		}
		return m
	})
	s = basicRe.ReplaceAllStringFunc(s, func(m string) string {
		parts := strings.Fields(m)
		if len(parts) != 2 {
			return m
		}
		switch strings.ToLower(parts[1]) {
		case "authentication", "auth", "authorization":
			return m
		}
		v := parts[1]
		if strings.ContainsAny(v, "0123456789+/=") ||
			(strings.ToLower(v) != v && strings.ToUpper(v) != v) {
			return "Basic [redacted]"
		}
		return m
	})
	s = jwtRe.ReplaceAllString(s, "[redacted-jwt]")
	s = tokenShapeRe.ReplaceAllString(s, "[redacted-token]")
	s = jsonLabelRe.ReplaceAllString(s, "$1\"[redacted]\"")
	s = labelledRe.ReplaceAllStringFunc(s, func(m string) string {
		parts := labelledRe.FindStringSubmatch(m)
		if len(parts) != 5 {
			return m
		}
		sep, value := parts[3], parts[4]
		label := strings.ToLower(parts[2])
		passwordLabel := label == "password" || label == "passwd" || label == "pwd"
		if strings.ContainsAny(sep, ":=") || passwordLabel || credentialShaped(value) {
			return parts[1] + parts[2] + sep + "[redacted]"
		}
		return m
	})
	s = urlCredRe.ReplaceAllString(s, "$1[redacted]@")
	s = querySecretRe.ReplaceAllString(s, "$1[redacted]")
	s = emailRe.ReplaceAllString(s, "[redacted-email]")
	return s
}

func TestScrubGateEquivalence(t *testing.T) {
	cases := []string{
		"",
		"Scope the lookup by owner in the data layer; return 404.",
		"object-level authorization in the data layer",
		"token never stored; basic authentication stays prose",
		"Bearer abcdefgh12345678",
		"BEARER abc123",
		"bearer of bad news",
		"Basic dXNlcjpwYXNzd29yZA==",
		"basic validation",
		"Authorization: Bearer abcdefgh12345678",
		"Cookie: session=abc123; theme=dark",
		`{"password": "hunter2", "api_key": "xyz"}`,
		"password hunter2",
		"client_secret=abcdefgh12345678",
		"aws_secret_access_key = abcdefgh12345678",
		"session_id: abcdefgh12345678",
		"ey" + "JhbGciOiJIUzI1NiJ9." + "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart",
		"gh" + "p_0123456789abcdefghij0123456789abcd",
		"AK" + "IAIOSFODNN7EXAMPLE",
		"xo" + "xb-1234567890-abcdefghij",
		"sk" + "-0123456789abcdefghij",
		"https://user:pass@lab.example/api/orders/42",
		"https://lab.example/api?token=abcdefgh12345678&view=full",
		"contact alice@example.com for details",
		"-----BEGIN " + "RSA PRIVATE KEY-----\nabc123\n-----END RSA PRIVATE KEY-----",
		"b0la-canary-0123456789abcdef0123456789abcdef",
		"B0LA-CANARY-0123456789ABCDEF0123456789ABCDEF",
		"b0la%2dcanary%2d0123456789abcdef0123456789abcdef",
		"paſſword hunter2", // ſ folds to s under (?i)
		"café owner résumé",
		"pwd: hunter2",
		"private_key=abcdefgh12345678",
		"refresh_token abcdefgh12345678",
		"plain title with | pipe and <angle>",
	}
	for _, in := range cases {
		if got, want := scrub(in), scrubReference(in); got != want {
			t.Errorf("scrub(%q) = %q, ungated = %q", in, got, want)
		}
	}
}
