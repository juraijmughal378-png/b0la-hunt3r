package paramtype

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening round 2 (2026-12-12 extra): JSON
// family edges, malformed bodies and isIDShaped pinned.

func TestJSONFamilyEdges(t *testing.T) {
	cases := map[string]string{
		`"x"`:     "json-string",
		`{"a":1}`: "json-object",
		`[1]`:     "json-array",
		`true`:    "json-bool",
		`false`:   "json-bool",
		`null`:    "json-null",
		`42`:      "json-number",
		``:        "json-null",
	}
	for raw, want := range cases {
		if got := jsonFamily([]byte(raw)); got != want {
			t.Fatalf("jsonFamily(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestMalformedBodiesIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/x", RequestBody: `{"broken":`},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/x", RequestBody: `[1,2,3]`},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "://bad?x[$ne]=1"},
	})
	for _, e := range entries {
		if e.Verdict == VerdictMultiType {
			t.Fatalf("malformed body judged: %+v", entries)
		}
	}
}

func TestIsIDShaped(t *testing.T) {
	cases := map[string]bool{
		"42":                                   true,
		"550e8400-e29b-41d4-a716-446655440000": true,
		"507f1f77bcf86cd799439011":             true,
		"507f1f77bcf86cd79943901g":             false,
		"orders":                               false,
		"":                                     false,
	}
	for seg, want := range cases {
		if got := isIDShaped(seg); got != want {
			t.Fatalf("isIDShaped(%q) = %v, want %v", seg, got, want)
		}
	}
}

// Round 3: empty-base bracket names and matrix segments.
func TestAnalyzeRound3Edges(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/x?[0]=1&id=42"},
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	if got := templateOf("https://api.example.test/;jsessionid=ABC"); got != "/" {
		t.Fatalf("templateOf matrix-only = %q", got)
	}
}
