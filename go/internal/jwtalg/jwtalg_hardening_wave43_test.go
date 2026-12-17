package jwtalg

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 43: identity/method padding must not split
// aggregation or inject Detail lines; an empty identity
// is not an identity.
func TestWave43IdentityMethodNormalisation(t *testing.T) {
	tok := token(`{"alg":"HS256","typ":"JWT"}`, "c2ln")
	e := only(t, Analyze([]models.Exchange{
		ex(" alice ", " get ", "https://api.example.test/me", 200, tok, ""),
		ex("alice\nFAKE", "G ET", "https://api.example.test/me", 200, tok, ""),
		ex("alice\u200b", "GET", "https://api.example.test/me", 401, tok, ""),
		ex("", "GET", "https://api.example.test/me", 200, tok, ""),
	}))
	if e.Method != "GET" || e.Hits != 4 {
		t.Fatalf("entry = %+v", e)
	}
	if len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("identities = %q", e.Identities)
	}
	if strings.Contains(e.Detail(), "\n") || strings.Contains(e.Detail(), "FAKE") {
		t.Fatalf("detail injection: %q", e.Detail())
	}
}

// A header segment that is not exactly one JSON object
// (trailing closers or a second object) is not a JOSE
// header a verifier would read the same way.
func TestWave43HeaderTrailingGarbage(t *testing.T) {
	for _, header := range []string{
		`{"alg":"none"}}`, `{"alg":"none"}]`,
		`{"alg":"none"} {"alg":"HS256"}`, `{"alg":"none"}x`,
	} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/me", 200, token(header, ""), ""),
		}); len(got) != 0 {
			t.Fatalf("header %q inventoried: %+v", header, got)
		}
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200,
			token("{\"alg\":\"none\"} \t", ""), ""),
	}))
	if e.Verdict != VerdictAlgNoneServed {
		t.Fatalf("trailing whitespace header: %+v", e)
	}
}

// Duplicate alg keys are judged worst-first; a non-string
// duplicate must not hide a string "none" beside it,
// while a lone non-string alg is still not a JWT.
func TestWave43DuplicateAlgNonString(t *testing.T) {
	for _, header := range []string{
		`{"alg":"none","alg":123}`, `{"alg":123,"alg":"none"}`,
		`{"alg":null,"alg":"NoNe"}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/me", 200, token(header, ""), ""),
		}))
		if e.Verdict != VerdictAlgNoneServed || e.Algorithm != "none" {
			t.Fatalf("header %q: %+v", header, e)
		}
	}
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200,
			token(`{"alg":123}`, ""), ""),
	}); len(got) != 0 {
		t.Fatalf("lone non-string alg inventoried: %+v", got)
	}
}

// More kid shapes: filter-bypass traversal spellings and
// a NoSQL-operator kid object. Ordinary dotted key ids
// and a plain object kid stay quiet.
func TestWave43KidMoreShapes(t *testing.T) {
	shaped := []string{
		"....//secret", "....\\\\secret", ".%2e/secret",
		"%2e./secret", "..%00/secret", "..;/..;/secret",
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
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200,
			token(`{"alg":"RS256","kid":{"$gt":""}}`, "c2ln"), ""),
	}))
	if !e.HasKid || !e.KidInjectionShaped {
		t.Fatalf("operator kid object: %+v", e)
	}
	for _, kid := range []string{"v1..v2", "key..pem", "prod.2024.01"} {
		tok := token(`{"alg":"RS256","kid":`+fmt.Sprintf("%q", kid)+`}`, "c2ln")
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/me", 200, tok, ""),
		}))
		if e.KidInjectionShaped {
			t.Fatalf("benign kid %q flagged: %+v", kid, e)
		}
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200,
			token(`{"alg":"RS256","kid":{"v":1}}`, "c2ln"), ""),
	}))
	if !e.HasKid || e.KidInjectionShaped {
		t.Fatalf("plain object kid: %+v", e)
	}
}

// A token carried only in the URL fragment was never sent
// to the server; host spellings of one endpoint (case,
// trailing dot, default port, percent-encoded) group.
func TestWave43FragmentAndHostFolding(t *testing.T) {
	tok := token(`{"alg":"none","typ":"JWT"}`, "")
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me#t="+tok, 200, "", ""),
	}); len(got) != 0 {
		t.Fatalf("fragment token inventoried: %+v", got)
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://API.example.test.:443/me", 200, tok, ""),
		ex("alice", "GET", "https://%61pi.example.test/me", 200, tok, ""),
		ex("alice", "GET", "https://api.example.test/me", 200, tok, ""),
	}))
	if e.Endpoint != "https://api.example.test/me" || e.Hits != 3 {
		t.Fatalf("entry = %+v", e)
	}
}
