package report

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
)

// Wave4 (extra, 2026-12-20): evasions the wave53 scrubber
// missed — format-character splits beyond its list,
// JSON/JS escape spellings, compound credential keys,
// whole Cookie/Authorization header values, newer key
// prefixes, PGP private-key blocks, lookalike labels and
// validated payment/identity numbers. None may render in
// Markdown or HTML; ordinary prose must survive.
func TestWave4SecretsNeverRendered(t *testing.T) {
	secret := "hunter2secret99"
	cases := []struct {
		name   string
		detail string
		banned []string
	}{
		{"variation selector label", "pass\ufe0fword=" + secret, []string{secret}},
		{"variation selector canary", "b0la-canary\ufe0fdeadbeefcafe99", []string{"deadbeefcafe99"}},
		{"braille blank canary", "b0la\u2800-canary-deadbeefcafe99", []string{"deadbeefcafe99"}},
		{"braille blank label", "pass\u2800word=" + secret, []string{secret}},
		{"unicode escape label", `\u0070assword=` + secret, []string{secret}},
		{"unicode escape equals", `password\u003d` + secret, []string{secret}},
		{"hex escape label", `\x70assword=` + secret, []string{secret}},
		{"compound aws key", "aws_secret_access_key=Ab3dEf6hIjKlMnOp", []string{"Ab3dEf6hIjKlMnOp"}},
		{"compound webhook", "webhook_secret=Ab3dEf6hIjKlMnOp", []string{"Ab3dEf6hIjKlMnOp"}},
		{"pin cvv signature auth", "pin=4829 cvv=731 signature=Ab3dEf6hIjKl auth=Ab3dEf6hIjKl",
			[]string{"4829", "731", "Ab3dEf6hIjKl"}},
		{"pin space form", "pin 4829 entered", []string{"4829"}},
		{"x-signature header", "x-signature: Ab3dEf6hIjKlMnOp", []string{"Ab3dEf6hIjKlMnOp"}},
		{"cookie second pair", "Cookie: theme=dark; prefs=Ab3dEf6hIjKlMnOpQr",
			[]string{"Ab3dEf6hIjKlMnOpQr", "theme=dark"}},
		{"digest params", "Authorization: Digest username=bob, response=Ab3dEf6hIjKlMnOp",
			[]string{"Ab3dEf6hIjKlMnOp", "username=bob"}},
		{"token scheme short", "Token abc12345", []string{"abc12345"}},
		{"new prefixes", "hf_Ab3dEf6hIjKlMnOpQrStUv npm_Ab3dEf6hIjKlMnOpQrStUv " +
			"GOCSPX-Ab3dEf6hIjKlMnOpQrStUv sk_test_Ab3dEf6hIjKlMnOp",
			[]string{"Ab3dEf6hIjKlMnOpQrStUv", "sk_test_Ab3dEf6hIjKlMnOp"}},
		{"password is", "password is " + secret, []string{secret}},
		{"escaped json", `{\"password\": \"` + secret + `\"}`, []string{secret}},
		{"passphrase label", "passphrase=correct-horse-battery99", []string{"correct-horse-battery99"}},
		{"bare userinfo", "user:pass99@localhost/db", []string{"pass99"}},
		{"pgp private key", "-----BEGIN PGP PRIVATE KEY BLOCK----- abcDEF123456 " +
			"-----END PGP PRIVATE KEY BLOCK-----", []string{"abcDEF123456"}},
		{"cyrillic label", "p\u0430ssword=" + secret, []string{secret}},
		{"math bold label", "\U0001d429\U0001d41a\U0001d42c\U0001d42c\U0001d430\U0001d428\U0001d42b\U0001d41d=" + secret,
			[]string{secret}},
		{"card ssn iban", "card 4111 1111 1111 1111 ssn 123-45-6789 iban DE89370400440532013000",
			[]string{"4111 1111", "123-45-6789", "DE89370400440532013000"}},
		{"tel uri", "call tel:+923001234567 now", []string{"923001234567"}},
	}
	for _, tc := range cases {
		found := []signals.Signal{{Module: "m", Verdict: "v",
			Subject: "GET /x", Detail: tc.detail}}
		for name, out := range map[string]string{
			"markdown": Markdown(found, Meta{}),
			"html":     HTML(found, Meta{}),
		} {
			for _, banned := range tc.banned {
				if strings.Contains(out, banned) {
					t.Errorf("%s/%s: leaked %q:\n%s", tc.name, name, banned, out)
				}
			}
		}
	}
}

func TestWave4OrdinaryProsePreserved(t *testing.T) {
	detail := "the password field was returned; Authorization: missing on /admin; " +
		"token missing; order 4111 1111 1111 1112; ref 666-12-3456; " +
		"iban DE00370400440532013000 invalid; \u043f\u0440\u0438\u0432\u0435\u0442"
	out := Markdown([]signals.Signal{{Module: "m", Verdict: "v",
		Subject: "GET /x", Detail: detail}}, Meta{})
	for _, want := range []string{"the password field was returned",
		"Authorization: missing on /admin", "token missing",
		"4111 1111 1111 1112", "666-12-3456",
		"DE00370400440532013000", "\u043f\u0440\u0438\u0432\u0435\u0442"} {
		if !strings.Contains(out, want) {
			t.Errorf("ordinary prose %q lost:\n%s", want, out)
		}
	}
}
