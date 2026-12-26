package postmessageguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func covExchange(identity, method, url, body string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, Status: status,
		URL: url, ResponseBody: body}
}

func TestDetailJSONParseAndUnknownVerdict(t *testing.T) {
	e := Entry{Template: "/embed", Method: "GET", Verdict: VerdictListenerJSONParse,
		Identities: []string{"alice", "bob"}, Hits: 3, Statuses: []int{200, 204},
		Shapes: []string{"listener+json-parse"}}
	d := e.Detail()
	for _, want := range []string{
		"GET /embed", "JSON.parse()s message data", "no origin check",
		"listener+json-parse", "3 hit(s)", "alice, bob", "[200 204]",
		"signal only", "validate event.origin against an exact allowlist before parsing",
	} {
		if !strings.Contains(d, want) {
			t.Errorf("JSON-parse detail missing %q: %s", want, d)
		}
	}

	// An unrecognised verdict claims nothing (2026-12-26
	// honesty semantics: it used to fall through to the
	// explicit-target wording).
	e.Verdict = "postmessageguard_something_new"
	e.Shapes = []string{"explicit-target:parent.example.test"}
	d = e.Detail()
	if strings.Contains(d, "sends postMessage to an explicit origin") ||
		!strings.Contains(d, "verdict not judged") ||
		!strings.Contains(d, "explicit-target:parent.example.test") {
		t.Fatalf("unknown-verdict detail = %s", d)
	}
}

func TestAnalyzeBodyTruncation(t *testing.T) {
	listener := `<script>addEventListener('message', h);</script>`
	// Listener entirely past the scan cap: not inventoried.
	past := strings.Repeat("x", maxBodyScan) + listener
	if entries := Analyze([]models.Exchange{
		covExchange("alice", "GET", "https://app.example.test/a", past, 200),
	}); len(entries) != 0 {
		t.Fatalf("listener past cap produced entries = %+v", entries)
	}
	// Listener inside the cap with padding beyond it: still found once.
	inside := listener + strings.Repeat("x", maxBodyScan)
	entries := Analyze([]models.Exchange{
		covExchange("alice", "GET", "https://app.example.test/a", inside, 200),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictListenerNoOriginCheck ||
		entries[0].Hits != 1 {
		t.Fatalf("listener inside cap entries = %+v", entries)
	}
}

func TestAnalyzeSortTieBreakers(t *testing.T) {
	wild := `<script>parent.postMessage(s, '*');</script>`
	entries := Analyze([]models.Exchange{
		covExchange("alice", " post ", "https://app.example.test/b", wild, 200),
		covExchange("alice", "GET", "https://app.example.test/z", wild, 200),
		covExchange("alice", "GET", "https://app.example.test/a", wild, 200),
		covExchange("alice", "GET", "https://app.example.test/a",
			`<script>addEventListener('message', h);</script>`, 200),
		// Quiet entry must sort after every loud one.
		covExchange("alice", "DELETE", "https://app.example.test/a",
			`<script>parent.postMessage(s, 'https://parent.example.test');</script>`, 200),
	})
	type key struct{ method, template, verdict string }
	want := []key{
		{"GET", "/a", VerdictListenerNoOriginCheck},
		{"GET", "/a", VerdictWildcardTarget},
		{"GET", "/z", VerdictWildcardTarget},
		{"POST", "/b", VerdictWildcardTarget},
		{"DELETE", "/a", VerdictExplicitTarget},
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, w := range want {
		got := key{entries[i].Method, entries[i].Template, entries[i].Verdict}
		if got != w {
			t.Fatalf("entries[%d] = %+v, want %+v (all: %+v)", i, got, w, entries)
		}
	}
}

func TestTemplateOfEdgeCases(t *testing.T) {
	cases := map[string]string{
		"":                             "/",
		"https://app.example.test":     "/",
		"https://app.example.test/":    "/",
		"https://app.example.test/%zz": "/", // invalid URL escape: parse error
		"http://[::1":                  "/", // unterminated host literal
		"https://app.example.test/;jsessionid=abc/dashboard":                  "/dashboard",
		"https://app.example.test/users/;x/42":                                "/users/{id}",
		"https://app.example.test/profile;tab=1":                              "/profile",
		"https://app.example.test/;only-matrix":                               "/",
		"https://app.example.test/users/123e4567-e89b-12d3-a456-426614174000": "/users/{id}",
		"https://app.example.test/items/507f1f77bcf86cd799439011":             "/items/{id}",
		"https://app.example.test/items/507F1F77BCF86CD799439011":             "/items/{id}",
		"https://app.example.test/users/alice":                                "/users/alice",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Errorf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestIsIDShaped(t *testing.T) {
	cases := map[string]bool{
		"":                                     false,
		"0":                                    true,
		"12345":                                true,
		"12a45":                                false,
		"alice":                                false,
		"123e4567-e89b-12d3-a456-426614174000": true,  // UUID shape
		"123e4567xe89b-12d3-a456-426614174000": false, // 36 chars, dash misplaced
		"123e4567-e89b-12d3-a456-42661417400":  false, // 35 chars
		"507f1f77bcf86cd799439011":             true,  // 24 lower hex
		"507F1F77BCF86CD799439011":             true,  // 24 upper hex
		"507f1f77bcf86cd79943901g":             false, // 24 chars, non-hex tail
		"g07f1f77bcf86cd799439011":             false, // 24 chars, non-hex head
		"507f1f77bcf86cd79943901":              false, // 23 hex chars
	}
	for seg, want := range cases {
		if got := isIDShaped(seg); got != want {
			t.Errorf("isIDShaped(%q) = %v, want %v", seg, got, want)
		}
	}
}

func TestAnalyzeStatusBoundariesAndEmpty(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %+v", entries)
	}
	body := `<script>addEventListener('message', h);</script>`
	var exchanges []models.Exchange
	for _, status := range []int{100, 199, 200, 299, 300, 404} {
		exchanges = append(exchanges,
			covExchange("alice", "GET", "https://app.example.test/a", body, status))
	}
	entries := Analyze(exchanges)
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v, want one entry with 2 hits (200 and 299)", entries)
	}
	if len(entries[0].Statuses) != 2 || entries[0].Statuses[0] != 200 ||
		entries[0].Statuses[1] != 299 {
		t.Fatalf("statuses = %v", entries[0].Statuses)
	}
}

func TestAnalyzeAggregationAndExplicitHostFolding(t *testing.T) {
	// Same template via different IDs; explicit hosts differ only in
	// case/port/path, so shapes fold to one lower-cased host while
	// hits, identities and statuses aggregate sorted.
	entries := Analyze([]models.Exchange{
		covExchange("bob", "get", "https://app.example.test/users/42",
			`<script>parent.postMessage(s, 'https://Parent.Example.Test:8443/frame');</script>`, 204),
		covExchange("alice", "GET", "https://app.example.test/users/99",
			`<script>parent.postMessage(s, "https://parent.example.test"); win.postMessage(s, 'http://other.example.test');</script>`, 200),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Template != "/users/{id}" || e.Method != "GET" || e.Hits != 3 {
		t.Fatalf("entry = %+v", e)
	}
	if strings.Join(e.Identities, ",") != "alice,bob" {
		t.Fatalf("identities = %v", e.Identities)
	}
	if len(e.Statuses) != 2 || e.Statuses[0] != 200 || e.Statuses[1] != 204 {
		t.Fatalf("statuses = %v", e.Statuses)
	}
	wantShapes := "explicit-target:other.example.test,explicit-target:parent.example.test"
	if strings.Join(e.Shapes, ",") != wantShapes {
		t.Fatalf("shapes = %v, want %s", e.Shapes, wantShapes)
	}
}

func TestAnalyzeOriginCheckSuppressesJSONParseVerdict(t *testing.T) {
	body := `<script>addEventListener('message', e => {
		if (e.origin !== 'https://ok.example.test') return;
		handle(JSON.parse(e.data)); });</script>`
	entries := Analyze([]models.Exchange{
		covExchange("alice", "GET", "https://app.example.test/embed", body, 200),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictListenerWithOriginCheck {
		t.Fatalf("entries = %+v, want only the quiet origin-check verdict", entries)
	}
}

func TestAnalyzeWildcardDoesNotCrossStatements(t *testing.T) {
	// The '*' belongs to a later statement, not to this postMessage call.
	body := `<script>parent.postMessage(state); var target = '*';</script>`
	if entries := Analyze([]models.Exchange{
		covExchange("alice", "GET", "https://app.example.test/a", body, 200),
	}); len(entries) != 0 {
		t.Fatalf("entries = %+v, want none", entries)
	}
}
