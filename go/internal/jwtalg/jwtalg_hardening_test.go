package jwtalg

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 10 (2026-12-16): duplicate JSON keys are a
// parser differential — some verifiers take the first alg/kid,
// others the last — so the dangerous spelling must win the
// inventory whichever order it appears in.
func TestHardeningDuplicateHeaderKeys(t *testing.T) {
	for name, header := range map[string]string{
		"none second": `{"alg":"HS256","alg":"none","typ":"JWT"}`,
		"none first":  `{"alg":"none","alg":"HS256","typ":"JWT"}`,
		"escaped dup": `{"alg":"HS256","a\u006cg":"none"}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/me", 200, token(header, ""), ""),
		}))
		if e.Verdict != VerdictAlgNoneServed || e.Algorithm != "none" {
			t.Fatalf("%s: entry = %+v", name, e)
		}
	}
	for name, header := range map[string]string{
		"kid first":  `{"alg":"HS256","kid":"../../secret","kid":"prod-1"}`,
		"kid second": `{"alg":"HS256","kid":"prod-1","kid":"../../secret"}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/me", 200, token(header, "c2ln"), ""),
		}))
		if e.Verdict != VerdictKidInjectionShapedServed || !e.KidInjectionShaped {
			t.Fatalf("%s: entry = %+v", name, e)
		}
	}
}

// Kid shapes a key-lookup verifier would resolve outside an
// allowlist: absolute paths, file/URL kids, matrix-param and
// double/overlong-encoded traversal. Ordinary key ids that
// merely contain a separator or the word union as a name
// segment must stay quiet.
func TestHardeningKidShapes(t *testing.T) {
	shaped := []string{
		"/etc/passwd", `C:\keys\prod.pem`, "file:///etc/passwd",
		"https://evil.example.test/key.pem", "..;/secret",
		"..%252f..%252fsecret", "..%c0%afsecret", "%252e%252e%252fsecret",
		"x' UNION/**/SELECT secret--",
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
	benign := []string{"prod-key-2024-01", "keys/prod-2024", "union-key-2024", "reunion-1", "tenant:prod:1"}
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

// Boundary spellings: an empty payload segment is still the
// alg=none shape; a candidate glued to more base64url/padding
// junk is a truncated read of a longer string, not a token;
// NBSP is not ASCII whitespace a verifier trims.
func TestHardeningTokenBoundaries(t *testing.T) {
	none := token(`{"alg":"none","typ":"JWT"}`, "")
	header := strings.Split(none, ".")[0]
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200, header+"..", ""),
	}))
	if e.Verdict != VerdictAlgNoneServed {
		t.Fatalf("empty payload: %+v", e)
	}
	for _, body := range []string{none + "=extra", none + "==="} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/me", 200, body, ""),
		}); len(got) != 0 {
			t.Fatalf("glued candidate %q inventoried: %+v", body, got)
		}
	}
	nbsp := token("{\"alg\":\"none\u00a0\",\"typ\":\"JWT\"}", "")
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200, nbsp, ""),
	}))
	if e.Verdict == VerdictAlgNoneServed || e.Algorithm == "none" {
		t.Fatalf("NBSP-padded alg read as none: %+v", e)
	}
}

// A token whose dots are double-percent-encoded in the URL
// still reaches stacks that decode twice.
func TestHardeningDoubleEncodedURLToken(t *testing.T) {
	tok := token(`{"alg":"none","typ":"JWT"}`, "")
	enc := strings.ReplaceAll(tok, ".", "%252e")
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me?t="+enc, 200, "", ""),
	}))
	if e.Verdict != VerdictAlgNoneServed {
		t.Fatalf("entry = %+v", e)
	}
	assertValueFree(t, e, tok)
}

// Huge dotted noise must not hide or invent tokens, and a
// huge alg value is recorded as "other", never echoed.
func TestHardeningHugeAndUnicode(t *testing.T) {
	noise := strings.Repeat("aaaaaaaa.bbbbbbbb.cccccccc ", 40000)
	tok := token(`{"alg":"`+strings.Repeat("A", 5000)+`","typ":"JWT","kid":"ключ-1"}`, "c2ln")
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200, noise+tok, ""),
	}))
	if e.Algorithm != "other" || e.KidInjectionShaped {
		t.Fatalf("entry = %+v", e)
	}
	if strings.Contains(e.Detail(), strings.Repeat("A", 100)) {
		t.Fatalf("huge alg echoed: %s", e.Detail())
	}
}
