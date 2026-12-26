package jwtalg

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func modelsExchange(body string) []models.Exchange {
	return []models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200, body, ""),
	}
}

// Review 2026-12-26: disguised alg/kid spellings and
// token encodings that evaded the inventory, with
// positive controls that genuine shapes still emit and
// no token/kid value ever prints.

func TestReview20261226KidEncodedWhitespaceAndTraversal(t *testing.T) {
	for _, kid := range []string{
		`x union%0aselect password from users`,
		`x union%0d%0aall%0cselect password from users`,
		`..%u2215..%u2215etc%u2215passwd`,
		`..%u005c..%u005cwindows%u005cwin.ini`,
		`..%e0%80%af..%e0%80%afetc/passwd`,
	} {
		tok := token(`{"alg":"HS256","kid":"`+kid+`"}`, "c2ln")
		e := only(t, Analyze(modelsExchange(tok)))
		if !e.KidInjectionShaped || e.Verdict != VerdictKidInjectionShapedServed {
			t.Fatalf("kid %q: entry = %+v, want injection-shaped served", kid, e)
		}
		assertValueFree(t, e, tok, kid)
	}
	// Positive control: an ordinary kid stays unflagged.
	tok := token(`{"alg":"HS256","kid":"key-2026-01"}`, "c2ln")
	e := only(t, Analyze(modelsExchange(tok)))
	if e.KidInjectionShaped || e.Verdict != VerdictJWTServed {
		t.Fatalf("ordinary kid flagged: %+v", e)
	}
}

func TestReview20261226AlgNoneNULSuffix(t *testing.T) {
	// A NUL-terminated alg truncates to "none" in
	// C-backed verifiers; it must inventory as none,
	// not as a harmless "other".
	tok := token("{\"alg\":\"none\\u0000\",\"typ\":\"JWT\"}", "")
	e := only(t, Analyze(modelsExchange(tok)))
	if e.Algorithm != "none" || e.Verdict != VerdictAlgNoneServed {
		t.Fatalf("entry = %+v, want alg none served", e)
	}
	assertValueFree(t, e, tok)
}

func TestReview20261226StandardBase64Header(t *testing.T) {
	// Some issuers/verifiers accept the standard base64
	// alphabet in segments (jwtclaims already does); a
	// header segment carrying + or / must not make an
	// alg=none token invisible.
	header := base64.StdEncoding.EncodeToString(
		[]byte(`{"alg":"none","kid":"???"}`))
	if !strings.ContainsAny(header, "+/") {
		t.Fatalf("fixture header %q has no standard-alphabet byte", header)
	}
	tok := header + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"x"}`)) + "."
	e := only(t, Analyze(modelsExchange(tok)))
	if e.Algorithm != "none" || e.Verdict != VerdictAlgNoneServed {
		t.Fatalf("entry = %+v, want alg none served", e)
	}
	assertValueFree(t, e, tok, "???")
}

func TestReview20261226JSONEscapedDots(t *testing.T) {
	// A JSON body spelling the segment dots as
	// \u002e decodes to the same token for any JSON
	// parser; the inventory must see through it.
	tok := token(`{"alg":"none","typ":"JWT"}`, "")
	body := `{"token":"` + strings.ReplaceAll(tok, ".", `\u002e`) + `"}`
	e := only(t, Analyze(modelsExchange(body)))
	if e.Verdict != VerdictAlgNoneServed {
		t.Fatalf("entry = %+v, want alg none served", e)
	}
	assertValueFree(t, e, tok)
}
