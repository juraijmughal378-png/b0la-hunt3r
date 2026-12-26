package evidence

import (
	"strings"
	"testing"
)

// Lane BM (2026-12-24): scrubCredentialText regexes run
// behind exact necessary-condition gates. Equivalence is
// pinned against the ungated regex chain over a
// corpus covering every pattern, near-misses (keyword
// without value shape, punctuation without keyword), and
// the Unicode fold spellings the ASCII gate must not
// trust (long s, Kelvin sign — any non-ASCII byte opens
// every gate). The chain grew colon/XML/single-quote/
// short-name shapes in review 2026-12-26; the ungated
// copy below is the same chain, ungated.
func ungatedScrubCredentialText(s string) string {
	s = credentialHeaderRe.ReplaceAllString(s, "$1 REDACTED")
	s = credentialBearerRe.ReplaceAllString(s, "$1 REDACTED")
	s = credentialJSONRe.ReplaceAllString(s, "${1}REDACTED${2}")
	s = credentialJSONSingleRe.ReplaceAllString(s, "${1}REDACTED${2}")
	s = credentialXMLRe.ReplaceAllString(s, "${1}REDACTED${2}")
	s = credentialXMLShortRe.ReplaceAllString(s, "${1}REDACTED${2}")
	s = credentialColonRe.ReplaceAllString(s, "${1}REDACTED")
	s = credentialFormRe.ReplaceAllString(s, "$1=REDACTED")
	s = credentialShortRe.ReplaceAllString(s, "${1}${2}REDACTED")
	return s
}

func TestScrubCredentialGateEquivalence(t *testing.T) {
	cases := []string{
		// Ordinary rendered fields: no keyword, no match.
		"", "critical", "CWE-639", "Broken Access Control",
		"https://lab.example/users/42?view=full",
		"owner baseline reproduced twice; unauthenticated refused",
		// Punctuation without keyword.
		`{"id":42,"note":"a=b:c"}`, "a=b&c=d", "key: value",
		// Keyword without value shape (prose).
		"authorization is required for this endpoint",
		"the token bucket refills hourly",
		"session fixation discussed in the report",
		"bearer", "basic authentication explained",
		"password policy: minimum length applies",
		// Headers.
		"Authorization: Bearer abc.def-123",
		"authorization:rawvalue",
		"  Cookie: session=abc; theme=dark",
		"Set-Cookie: sid=abc; HttpOnly",
		"X-Api-Key: hunter2",
		"api-key: hunter2",
		"GET /x HTTP/1.1\nHost: lab\nAuthorization: Basic dXNlcjpwYXNz\n",
		"see Authorization: not-a-header-line",
		"Authorization:bearer",
		"bearer\nAuthorization:x",
		// Bearer/basic.
		"Bearer abc123._~+/=-",
		"bearer\tabc123",
		"BASIC dXNlcjpwYXNz",
		"prefix Bearer abc123 suffix",
		"Bearer ",
		"Bearerx abc123",
		// JSON fields.
		`{"accessToken":"abc123","id":42}`,
		`{"password" : "hunter2"}`,
		`{"api_key":"k","api-key":"k2","apikey":"k3"}`,
		`{"private_key":"pem","sessionId":"s","credential":"c"}`,
		`{"passwd":"p","secret":"s","cookie":"c","authorization":"a"}`,
		`{"token":""}`,
		`{"token":12345}`,
		`{"monkey":"banana","author":"alice"}`,
		`{"note":"token=abc123"}`,
		// Form fields.
		"access_token=abc123&next=/home",
		"sessionid=abc123",
		"userPassword=hunter2&confirm=hunter2",
		"api-key=k&private_key=p",
		"token=",
		"monkey=banana&author=alice",
		// Chain interactions: earlier replacement feeding
		// later stages.
		"Authorization: Bearer abc123\n{\"token\":\"xyz\"}",
		"Cookie: a=b\npassword=hunter2",
		"Bearer abc123 token=xyz",
		// Unicode fold spellings: gate must open all.
		"to\u212aen=abc123",          // Kelvin sign for k
		"\u017fecret=abc123",         // long s for s
		"{\"se\u017fsion\":\"abc\"}", // long s in JSON key
		"api-\u212aey: hunter2",      // Kelvin sign in header name
		"ba\u017fic dXNlcjpwYXNz",    // long s in basic
		"caf\u00e9 token=abc123",     // non-ASCII prose + form
		"caf\u00e9 \u2014 plain prose, no credentials",
		// Long keyword-free prose.
		strings.Repeat("the owner object was returned to the peer identity. ", 40),
	}
	for _, in := range cases {
		if got, want := scrubCredentialText(in), ungatedScrubCredentialText(in); got != want {
			t.Errorf("scrubCredentialText(%q) = %q, ungated %q", in, got, want)
		}
	}
	// The fold-spelling cases must actually redact, not
	// merely agree with the ungated chain on a no-op.
	// (Leading long-s "ſecret=" is the exception: the
	// form pattern's ASCII \b never fires before ſ, so
	// ungated and gated both leave it — equivalence
	// corpus only.)
	for _, in := range []string{
		"to\u212aen=abc123",
		"{\"se\u017fsion\":\"abc\"}", "api-\u212aey: hunter2",
		"ba\u017fic dXNlcjpwYXNz",
	} {
		got := scrubCredentialText(in)
		if !strings.Contains(got, "REDACTED") {
			t.Errorf("scrubCredentialText(%q) = %q, want a redaction", in, got)
		}
	}
}

// The gate itself: keyword-free ASCII fields open nothing,
// each pattern's necessary bytes open exactly its gate,
// and any non-ASCII byte opens all four.
func TestCredentialGates(t *testing.T) {
	cases := []struct {
		in   string
		want credentialGate
	}{
		{"critical", 0},
		{"CWE-639", 0},
		{`{"id":42}`, 0},
		{"Authorization: x", gateCredentialHeader |
			gateCredentialColon | gateCredentialShort},
		{"authorization discussed", 0},
		{"Bearer abc", gateCredentialBearer},
		{"basic abc", gateCredentialBearer},
		{`{"token":"x"}`, gateCredentialJSON |
			gateCredentialColon | gateCredentialShort},
		{"token=x", gateCredentialForm | gateCredentialShort},
		{"token discussed: at length", gateCredentialColon |
			gateCredentialShort},
		{`{"token" discussed}`, 0},
		{"<token>x</token>", gateCredentialXML},
		{"pin: 1234", gateCredentialColon | gateCredentialShort},
		{"caf\u00e9", gateCredentialAll},
		{"to\u212aen=x", gateCredentialAll},
	}
	for _, tc := range cases {
		if got := credentialGates(tc.in); got != tc.want {
			t.Errorf("credentialGates(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// Alloc check: a keyword-free field must not pay for the
// regex chain (or the scan) with allocations.
func TestScrubCredentialGateNoAlloc(t *testing.T) {
	for _, in := range []string{
		"critical",
		"CWE-639",
		"https://lab.example/users/42?view=full",
		"the owner object was returned to the peer identity",
	} {
		if n := testing.AllocsPerRun(50, func() { _ = scrubCredentialText(in) }); n != 0 {
			t.Errorf("scrubCredentialText(%q) allocs = %v, want 0", in, n)
		}
	}
}
