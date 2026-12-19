package jwtalg

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-19 hardening: a credential shape must never be
// recorded through the side doors — identity label, method,
// alg/typ header values (bounded to 32 chars, but a short
// credential fits), or a token-shaped host label. Ordinary
// labels, methods, algorithms and hosts stay readable.
func TestH19SecretShapesNeverRecorded(t *testing.T) {
	const secret = "ghp_1234567890abcdefghij"
	tok := token(`{"alg":"HS256","typ":"JWT"}`, "c2ln")
	e := only(t, Analyze([]models.Exchange{
		ex(secret, secret, "https://api.example.test/me", 200, tok, ""),
	}))
	assertValueFree(t, e, secret)
	if e.Method != "{redacted}" {
		t.Fatalf("secret method recorded: %+v", e)
	}
	if len(e.Identities) != 1 || e.Identities[0] != "{redacted}" {
		t.Fatalf("secret identity recorded: %+v", e)
	}

	// Secret-shaped alg/typ values fold to "other".
	weird := token(`{"alg":"`+secret+`","typ":"`+secret+`"}`, "c2ln")
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200, weird, ""),
	}))
	assertValueFree(t, e, secret)
	if e.Algorithm != "other" || e.Type != "other" {
		t.Fatalf("secret alg/typ recorded: %+v", e)
	}

	// Token-shaped host label must not print; the rest of
	// the authority and the route stay.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://"+secret+".example.test/me", 200, tok, ""),
	}))
	assertValueFree(t, e, secret)
	if e.Endpoint != "https://{redacted}.example.test/me" {
		t.Fatalf("endpoint = %q", e.Endpoint)
	}

	// Email identity label is personal data, not a label.
	e = only(t, Analyze([]models.Exchange{
		ex("alice@example.test", "GET", "https://api.example.test/me", 200, tok, ""),
	}))
	assertValueFree(t, e, "alice@example.test")
}

// Bidi/format characters in a label or method ride into
// Detail and split aggregation from the plain spelling;
// fullwidth spellings of one method/label are the same
// method/label to the stacks that fold them.
func TestH19FormatCharsAndFullwidthFold(t *testing.T) {
	tok := token(`{"alg":"none","typ":"JWT"}`, "")
	e := only(t, Analyze([]models.Exchange{
		ex("alice\u202e", "GET\u202e", "https://api.example.test/me", 401, tok, ""),
		ex("alice\u2066", "G\u200bET", "https://api.example.test/me", 200, tok, ""),
		ex("ａｌｉｃｅ", "ＧＥＴ", "https://api.example.test/me", 200, tok, ""),
		ex("alice", "GET", "https://api.example.test/me", 200, tok, ""),
	}))
	if e.Method != "GET" || e.Hits != 4 || e.Verdict != VerdictAlgNoneServed {
		t.Fatalf("entry = %+v", e)
	}
	if len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("identities = %q", e.Identities)
	}
	for _, r := range []string{"\u202e", "\u2066", "\u200b"} {
		if strings.Contains(e.Detail(), r) {
			t.Fatalf("format char %q in detail: %q", r, e.Detail())
		}
	}
}

// More kid shapes a key lookup would resolve outside an
// allowlist or splice into a query: bare/trailing parent
// segments, home-relative and scheme kids beyond
// http/https/file, whitespace-smuggled absolute paths,
// overlong-encoded dots, boolean SQLi without a quote,
// stacked queries, and nested/array NoSQL operators.
// Ordinary key ids stay quiet.
func TestH19KidMoreShapes20261219(t *testing.T) {
	shaped := []string{
		"..", "keys/..", "keys/..;", "~/.ssh/id_rsa",
		"\n/etc/passwd", "\r\n/etc/passwd",
		"ftp://evil.example.test/key.pem",
		"data:text/plain,AAAA",
		"php://filter/convert.base64-encode/resource=key",
		"%c0%ae%c0%ae/secret",
		"1 OR 1=1", "x; DROP TABLE keys",
	}
	for _, kid := range shaped {
		tok := token(`{"alg":"RS256","kid":`+fmt.Sprintf("%q", kid)+`}`, "c2ln")
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/me", 200, tok, ""),
		}))
		if !e.KidInjectionShaped {
			t.Fatalf("kid %q not shaped: %+v", kid, e)
		}
		assertValueFree(t, e, tok, kid)
	}
	for _, header := range []string{
		`{"alg":"RS256","kid":{"a":{"$gt":""}}}`,
		`{"alg":"RS256","kid":[{"$gt":""}]}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/me", 200,
				token(header, "c2ln"), ""),
		}))
		if !e.HasKid || !e.KidInjectionShaped {
			t.Fatalf("nested operator kid %s: %+v", header, e)
		}
	}
	benign := []string{
		"prod-key-2024", "keys/prod-2024", "tenant:prod:1",
		"data-key-2024", "ftp-key", "or-key-1", "key;v2",
		"urn:isbn:9780132350884",
	}
	for _, kid := range benign {
		tok := token(`{"alg":"RS256","kid":`+fmt.Sprintf("%q", kid)+`}`, "c2ln")
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/me", 200, tok, ""),
		}))
		if e.KidInjectionShaped || e.Verdict != VerdictJWTServed {
			t.Fatalf("benign kid %q flagged: %+v", kid, e)
		}
	}
}

// alg=none padded with the whitespace real trim functions
// strip (CR/LF/VT/FF, not only space/tab) is still the
// unsigned shape; a token form-encoded into a request
// body (dots percent-encoded) is presented to stacks
// that decode the form.
func TestH19AlgNoneWhitespaceAndFormBody(t *testing.T) {
	for _, algJSON := range []string{`"none\n"`, `"none\r\n"`, `"\tnone\u000b"`, `"none\f"`} {
		tok := token(`{"alg":`+algJSON+`,"typ":"JWT"}`, "")
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/me", 200, tok, ""),
		}))
		if e.Verdict != VerdictAlgNoneServed || e.Algorithm != "none" {
			t.Fatalf("alg %s: %+v", algJSON, e)
		}
	}
	tok := token(`{"alg":"none","typ":"JWT"}`, "")
	form := "grant_type=refresh&token=" + strings.ReplaceAll(tok, ".", "%2E")
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/login", 200, form, ""),
	}))
	if e.Verdict != VerdictAlgNoneServed {
		t.Fatalf("form-encoded token: %+v", e)
	}
	assertValueFree(t, e, tok)
}

// Lenient base64 decoders (Node, Python urlsafe with
// validation off) accept standard-alphabet '+'/'/' in
// the payload/signature segments; an alg=none token
// spelled that way is still presented. The header gate
// keeps dotted non-JWTs out.
func TestH19StandardBase64Payload(t *testing.T) {
	header := strings.Split(token(`{"alg":"none","typ":"JWT"}`, ""), ".")[0]
	tok := header + ".ab+cd/ef12.gh+ij/kl34"
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200, tok, ""),
	}))
	if e.Verdict != VerdictAlgNoneServed {
		t.Fatalf("entry = %+v", e)
	}
	assertValueFree(t, e, tok)
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200,
			"aaaaaaaa.bb+cc/dd.ee+ff/gg", ""),
	}); len(got) != 0 {
		t.Fatalf("dotted non-JWT inventoried: %+v", got)
	}
}
