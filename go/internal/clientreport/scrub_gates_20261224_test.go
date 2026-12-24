package clientreport

import (
	"strings"
	"testing"
)

// Lane BS 2026-12-24: scrub's regex gates tightened from
// "label word anywhere" to exact necessary conditions
// (scrub_gates_20261224.go). Every case must agree with
// the ungated reference chain (scrub_gate_wave4c), and
// the secret cases must really redact, not merely agree
// on a no-op. Cases avoid the strip-runes the reference
// Map predates (soft hyphen, bidi controls); those are
// pinned directly below.
func TestScrubTightGateEquivalence(t *testing.T) {
	cases := []string{
		// Prose that opened the old gates: label words,
		// URLs, "sk"/"asia" inside words, bearer/basic
		// without credential values. Unchanged.
		"BOLA: bob accessed alice's private object 7",
		"object-level authorization in the data layer",
		"the token never stored server-side",
		"basic validation and bearer of good news",
		"ask the task owner in asia about the risk",
		"see https://example.com/identity/api/v2/vehicle/123",
		"session handling and secret management guidance",
		"api design: private endpoints, client libraries",
		"contact the owner at the office tomorrow",
		"version eyJ is not a token, dots . . . here",
		"Authorization headers and cookies are checked",
		"password policy requires rotation",
		"the secret ingredient is patience",
		"a session id is issued at login",
		// Header / bearer / basic redactions.
		"Authorization: Bearer abcdefgh12345678",
		"cookie: session=abc123; theme=dark",
		"Authorization=Basic dXNlcjpwYXNz",
		"bearer abc12345",
		"Bearer a1b2",
		"basic dXNlcjpwYXNzd29yZA==",
		"basic authentication is enabled",
		"baſic dXNlcjpwYXNzd29yZA==",
		"cooKie: session=abc123",
		// Labelled redactions, every label shape family.
		"token=abc12345",
		"token: abc12345",
		"token abc12345",
		"token never",
		"_secret=abc12345",
		"client_secret: hunter2x",
		"aws_secret_access_key = abc12345",
		"secret_key abc12345",
		"api-key: abc12345",
		"api key abc12345",
		"apikey=abc12345",
		"private-key: abc12345",
		"session_id=abc12345",
		"sessionid abc12345",
		"access_token=abc12345",
		"refresh-token: abc12345",
		"auth token abc12345",
		"password hunter2",
		"passwd: hunter2",
		"pwd hunter2",
		"toKen=abc12345",
		"seſſion_id=abc12345",
		// JSON labelled redactions.
		`{"password": "hunter2", "user": "alice"}`,
		`{"access_token":"abc12345"}`,
		`{'api_key': 'abc12345'}`,
		`{"note": "token rotation policy"}`,
		`{"session_id": 12345678}`,
		// URL credentials and query secrets.
		"https://user:pass@example.com/path",
		"https://example.com/path?token=abc12345&x=1",
		"https://example.com/path?next=/home&lang=en",
		"redirect ?signature=abc12345 done",
		// Email, JWT, token shapes.
		"mail alice@example.com today",
		"mail alice@localhost today",
		"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart",
		"key ghp_1234567890abcdefghij1234",
		"key sk-1234567890abcdefgh",
		"key AKIA1234567890ABCDEF",
		"key xoxb-1234567890-abcdefghij",
		"hook https://hooks.slack.com/" + "services/T12345678/B12345678/abcdefghijklmnopqrstuvwx",
		"hook https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz0123456789",
		"prose SG. and SK are initials here",
		// Marker variant.
		"marker B0LA-CANARY-0123456789ABCDEF0123456789ABCDEF end",
		"marker b0la-canary-0123456789abcdef0123456789abcdeg end",
		// Chain interactions: earlier replacements beside
		// later patterns.
		"Authorization: Bearer abcdefgh12345678 token=abc12345",
		"-----BEGIN PRIVATE KEY-----\nabc123\n-----END PRIVATE KEY-----\ntoken=abc12345",
		"https://user:pass@example.com/?token=abc12345 mail alice@example.com",
		// Non-ASCII prose: gates stay exact, no redaction.
		"résumé — authorization guidance, “token” handling",
		"café ☕ session notes and private objects",
	}
	for _, in := range cases {
		if got, want := scrub(in), scrubReference(in); got != want {
			t.Errorf("scrub(%q) = %q, ungated = %q", in, got, want)
		}
	}
	// Secrets really redact (not agree-on-no-op).
	for _, in := range []string{
		"Authorization: Bearer abcdefgh12345678",
		"_secret=abc12345",
		"aws_secret_access_key = abc12345",
		`{"password": "hunter2"}`,
		"https://user:pass@example.com/path",
		"mail alice@example.com today",
		"key ghp_1234567890abcdefghij1234",
	} {
		got := scrub(in)
		for _, leak := range []string{"abcdefgh12345678", "abc12345",
			"hunter2", "user:pass", "alice@example.com",
			"ghp_1234567890abcdefghij1234"} {
			if strings.Contains(got, leak) {
				t.Errorf("scrub(%q) = %q, leaks %q", in, got, leak)
			}
		}
	}
}

// The strings.Map fast path: strip runes and invalid
// UTF-8 still strip/rewrite exactly; ordinary text
// (including non-ASCII) passes through.
func TestScrubStripFastPath(t *testing.T) {
	cases := map[string]string{
		"plain text":           "plain text",
		"café — résumé":        "café — résumé",
		"a\x01b\x7fc":          "abc",
		"a\u00adb":             "ab",
		"a\u202eb":             "ab",
		"a\ufeffb":             "ab",
		"keep\tnew\nlines\r\n": "keep\tnew\nlines\r\n",
		"bad \xff utf8":        "bad � utf8",
	}
	for in, want := range cases {
		if got := scrub(in); got != want {
			t.Errorf("scrub(%q) = %q, want %q", in, got, want)
		}
	}
}

// Ordinary rendered prose must not pay regex allocations:
// scrub of a gate-closed string allocates nothing.
func TestScrubGateClosedNoAlloc(t *testing.T) {
	for _, in := range []string{
		"critical",
		"BOLA: bob accessed alice's private object 7",
		"Scope the lookup by owner in the data layer; return 404 for non-owned objects; add a two-user regression test.",
		"https://example.com/identity/api/v2/vehicle/123/location",
	} {
		if allocs := testing.AllocsPerRun(20, func() {
			_ = scrub(in)
		}); allocs != 0 {
			t.Errorf("scrub(%q) allocs = %v, want 0", in, allocs)
		}
	}
}
