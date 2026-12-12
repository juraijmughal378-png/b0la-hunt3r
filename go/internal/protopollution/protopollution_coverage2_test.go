package protopollution

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were the sort's endpoint/key
// tiebreaks, onlyRefused's empty list, rawQuery's
// malformed-URL fallback (fragment strip, no query),
// scanJSON's depth cap, and unescape's invalid-escape
// passthrough.
func TestSortEndpointAndKeyTiebreaks(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Same verdict (served), same method: endpoint
		// decides first.
		ex("alice", "GET", "https://api.example.test/zeta", 200, `{"__proto__": {"x": 1}}`),
		ex("alice", "GET", "https://api.example.test/alpha", 200, `{"prototype": "x"}`),
		// Same endpoint and method as the second, other
		// key: key decides.
		ex("alice", "GET", "https://api.example.test/alpha", 200, `{"__proto__": {"x": 1}}`),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3: %+v", len(entries), entries)
	}
	if entries[0].Endpoint != "https://api.example.test/alpha" || entries[0].Key != KeyProto {
		t.Fatalf("first = %s %s", entries[0].Endpoint, entries[0].Key)
	}
	if entries[1].Endpoint != "https://api.example.test/alpha" || entries[1].Key != KeyPrototype {
		t.Fatalf("second = %s %s", entries[1].Endpoint, entries[1].Key)
	}
	if entries[2].Endpoint != "https://api.example.test/zeta" {
		t.Fatalf("third = %s", entries[2].Endpoint)
	}
}

func TestOnlyRefusedEmpty(t *testing.T) {
	if onlyRefused(nil) {
		t.Fatalf("empty status list must not be only-refused")
	}
	if !onlyRefused([]int{401, 403, 404}) {
		t.Fatalf("all-4xx must be only-refused")
	}
	if onlyRefused([]int{401, 500}) {
		t.Fatalf("4xx mixed with 5xx must not be only-refused")
	}
}

func TestRawQueryMalformedFallback(t *testing.T) {
	// Invalid percent-escape in the path: url.Parse
	// fails, so the manual split takes over.
	if got := rawQuery("http://h.test/%zz?__proto__=polluted"); got != "__proto__=polluted" {
		t.Fatalf("fallback query = %q", got)
	}
	// Fragment is stripped before the query is sought.
	if got := rawQuery("http://h.test/%zz#frag"); got != "" {
		t.Fatalf("fragment-only fallback = %q", got)
	}
	// A well-formed URL takes the parsed query.
	if got := rawQuery("https://h.test/api?a=1&__proto__=x"); got != "a=1&__proto__=x" {
		t.Fatalf("parsed query = %q", got)
	}
}

func TestScanJSONDepthCap(t *testing.T) {
	// A __proto__ key nested 513 objects deep is past
	// the walk bound and is not detected.
	deep := strings.Repeat(`{"a":`, 513) + `{"__proto__": 1}` + strings.Repeat(`}`, 513)
	if keys := detectKeys(ex("alice", "POST", "https://api.example.test/v1/x", 200, deep)); len(keys) != 0 {
		t.Fatalf("over-deep keys = %v, want none", keys)
	}
	// The same shape three deep is detected.
	shallow := `{"a": {"a": {"__proto__": 1}}}`
	if keys := detectKeys(ex("alice", "POST", "https://api.example.test/v1/x", 200, shallow)); len(keys) != 1 || keys[0] != KeyProto {
		t.Fatalf("shallow keys = %v", keys)
	}
}

func TestUnescapeInvalidPassthrough(t *testing.T) {
	if got := unescape("%zz"); got != "%zz" {
		t.Fatalf("invalid escape = %q, want passthrough", got)
	}
	if got := unescape("a%2Eb"); got != "a.b" {
		t.Fatalf("valid escape = %q, want a.b", got)
	}
}

// endpointTemplate edges: malformed URL, hostless path,
// userinfo/query stripping (2026-12-12 extra).
func TestEndpointTemplateEdges(t *testing.T) {
	cases := map[string]string{
		"://bad url":    "/",
		"/api/users/42": "/api/users/{id}",
		"https://user:pass@API.Example.Test/api/x?y=1#z":                       "https://api.example.test/api/x",
		"https://api.example.test/users/550e8400-e29b-41d4-a716-446655440000/": "https://api.example.test/users/{id}",
	}
	for raw, want := range cases {
		if got := endpointTemplate(raw); got != want {
			t.Fatalf("endpointTemplate(%q) = %q, want %q", raw, got, want)
		}
	}
}
