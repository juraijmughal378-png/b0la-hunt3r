package recovery

import (
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were subject()'s method-less
// form, Detail's default (never-served) branches,
// responseTokenFields' empty/invalid/deep/array/number
// paths, isTokenShaped's short/non-token branches,
// templateOf's outside-recovery token case, and
// Analyze's unparseable-URL skip.
// The existing ex() helper from recovery_test.go is
// reused (identity, method, url, status, responseBody).
func TestSubjectMethodless(t *testing.T) {
	e := Entry{Endpoint: "/forgot", Verdict: VerdictServed, ServedTo: []string{"alice"}}
	if got := e.Detail(); !strings.HasPrefix(got, "/forgot was served 2xx") {
		t.Fatalf("methodless detail = %q", got)
	}
}

func TestDetailNeverServedBranches(t *testing.T) {
	only4xx := Entry{Method: "GET", Endpoint: "lab/forgot", Verdict: VerdictRefused, Statuses: []int{403, 404}}
	if got := only4xx.Detail(); !strings.Contains(got, "only 4xx seen") {
		t.Fatalf("only-4xx detail = %q", got)
	}
	mixed := Entry{Method: "GET", Endpoint: "lab/forgot", Verdict: VerdictRefused, Statuses: []int{403, 500}}
	if got := mixed.Detail(); !strings.Contains(got, "was never served 2xx in the recordings") || strings.Contains(got, "only 4xx") {
		t.Fatalf("mixed-status detail = %q", got)
	}
}

func TestResponseTokenFieldsShapes(t *testing.T) {
	if got := responseTokenFields(""); got != nil {
		t.Fatalf("empty body = %v", got)
	}
	if got := responseTokenFields("{invalid json"); len(got) != 0 {
		t.Fatalf("invalid JSON = %v", got)
	}
	// Number-valued token field counts (shape, not value).
	if got := responseTokenFields(`{"reset_token": 123456}`); len(got) != 1 || got[0] != "reset_token" {
		t.Fatalf("number field = %v", got)
	}
	// Array of objects: the walk descends.
	if got := responseTokenFields(`[{"token": "abc"}, {"other": 1}]`); len(got) != 1 || got[0] != "token" {
		t.Fatalf("array field = %v", got)
	}
	// Depth bound: a token field nested 11 deep is not
	// reached (walk starts at depth 10).
	deep := strings.Repeat(`{"a":`, 11) + `{"token": "x"}` + strings.Repeat(`}`, 11)
	if got := responseTokenFields(deep); len(got) != 0 {
		t.Fatalf("over-deep field = %v", got)
	}
	// ... but at depth 10 it is.
	shallow := strings.Repeat(`{"a":`, 9) + `{"token": "x"}` + strings.Repeat(`}`, 9)
	if got := responseTokenFields(shallow); len(got) != 1 {
		t.Fatalf("depth-10 field = %v", got)
	}
	// Empty-string token field does not count.
	if got := responseTokenFields(`{"token": "   "}`); len(got) != 0 {
		t.Fatalf("blank token field = %v", got)
	}
}

func TestIsTokenShapedBranches(t *testing.T) {
	if isTokenShaped("ab") {
		t.Fatalf("2 chars must not be token-shaped")
	}
	if isTokenShaped("abc!def") {
		t.Fatalf("non-token char must not be token-shaped")
	}
	if !isTokenShaped("user@example.test") {
		t.Fatalf("email-shaped segment must be token-shaped")
	}
	if !isTokenShaped("AbCdEfGhIjKl") {
		t.Fatalf("12 mixed-case chars must be token-shaped")
	}
	if isTokenShaped("abcdefghijkl") {
		t.Fatalf("12 lowercase chars must not be token-shaped")
	}
	if !isTokenShaped("abc123") {
		t.Fatalf("6 chars with a digit must be token-shaped")
	}
}

func TestTemplateOfOutsideRecoveryToken(t *testing.T) {
	// A 40-char lowercase hex segment with no
	// recovery segment: not a long token (no digit,
	// no upper), but token-shaped by the shared rule
	// — it still folds to {token} and is never printed.
	parsed, err := url.Parse("https://api.example.test/v1/users/a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2")
	if err != nil {
		t.Fatalf("url: %v", err)
	}
	endpoint, isRecovery, params := templateOf(parsed)
	if isRecovery {
		t.Fatalf("no recovery segment, isRecovery must be false")
	}
	if !strings.Contains(endpoint, "{token}") {
		t.Fatalf("endpoint = %q, want {token}", endpoint)
	}
	if len(params) != 1 || params[0] != "path_token" {
		t.Fatalf("params = %v", params)
	}
}

func TestAnalyzeSkipsUnparseableURL(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "://bad url", 200, ""),
		ex("alice", "GET", "http://lab/forgot", 200, "{}"),
	})
	for _, e := range entries {
		if strings.Contains(e.Endpoint, "bad") {
			t.Fatalf("unparseable URL leaked: %+v", e)
		}
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were isLongToken's illegal
// character, templateOf's numeric segment after a
// recovery segment, and its token-shaped segment
// outside a recovery flow.
func TestIsLongTokenEdges(t *testing.T) {
	// A long value with an illegal character is not
	// a token.
	if isLongToken("abcdefghij1234567890!") {
		t.Fatalf("illegal char must not be a token")
	}
	// Hex with digits and letters is a token.
	if !isLongToken("0123456789abcdef0123") {
		t.Fatalf("hex token missed")
	}
	// Mixed-case with a digit is a token.
	if !isLongToken("AbCdEfGhIjKlMnOpQrSt1") {
		t.Fatalf("mixed token missed")
	}
	// Digits only, 20 long: the second loop returns
	// hasDigit, so a long digit run is token-shaped.
	if !isLongToken("01234567890123456789") {
		t.Fatalf("long digit run must be a token")
	}
	// Short digits only are not.
	if isLongToken("12345") {
		t.Fatalf("short digits must not be a token")
	}
}

func TestTemplateOfNumericAfterRecovery(t *testing.T) {
	parsed, err := url.Parse("https://api.example.test/reset-password/123456")
	if err != nil {
		t.Fatalf("url: %v", err)
	}
	endpoint, isRecovery, params := templateOf(parsed)
	if !isRecovery {
		t.Fatalf("reset-password must be a recovery endpoint")
	}
	if !strings.Contains(endpoint, "{id}") {
		t.Fatalf("endpoint = %q, want {id}", endpoint)
	}
	if len(params) != 1 || params[0] != "path_token" {
		t.Fatalf("params = %v, want [path_token]", params)
	}
}

func TestTemplateOfTokenOutsideRecovery(t *testing.T) {
	// A JWT-shaped segment on a plain path folds to
	// {token} and names path_token. (Note: a JWT is
	// also long-token-shaped, so it takes the
	// isLongToken case above this one; the
	// IsTokenPathSegment case needs an email-shaped
	// segment, which is token-shaped but not a long
	// token.)
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsY"
	parsed, err := url.Parse("https://api.example.test/files/" + jwt)
	if err != nil {
		t.Fatalf("url: %v", err)
	}
	endpoint, isRecovery, params := templateOf(parsed)
	if isRecovery {
		t.Fatalf("plain path must not be a recovery endpoint")
	}
	if !strings.Contains(endpoint, "{token}") {
		t.Fatalf("endpoint = %q, want {token}", endpoint)
	}
	if len(params) != 1 || params[0] != "path_token" {
		t.Fatalf("params = %v, want [path_token]", params)
	}
	// An email-shaped segment is token-shaped by the
	// shared rule but not a long token: it reaches
	// the IsTokenPathSegment case.
	parsed, err = url.Parse("https://api.example.test/files/alice@example.test")
	if err != nil {
		t.Fatalf("url: %v", err)
	}
	endpoint, isRecovery, params = templateOf(parsed)
	if isRecovery {
		t.Fatalf("plain path must not be a recovery endpoint")
	}
	if !strings.Contains(endpoint, "{token}") {
		t.Fatalf("email endpoint = %q, want {token}", endpoint)
	}
	if len(params) != 1 || params[0] != "path_token" {
		t.Fatalf("email params = %v, want [path_token]", params)
	}
}
