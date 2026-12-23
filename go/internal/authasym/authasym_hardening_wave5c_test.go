package authasym

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 5C hardening: specsecurity emits an "optional"
// state (an empty security alternative: anonymous is
// allowed), and authasym ranked it unknown (0) — so a
// public write beside an optional read was missed, and a
// public read beside an optional write was manufactured.
// Optional is public-strength. Express :id+ / :id*
// modifiers and two-parameter segments, Spring
// {id:\d+} regex constraints, and RFC 6570 operator
// templates ({;id}, {/id}, {?id}, {#id}) are parameter
// spellings, not separate resources.
func TestWave5COptionalAuthStrength(t *testing.T) {
	cases := []struct {
		read, write string
		want        int
		kind        string
	}{
		{"secured", "optional", 1, "write-optional-while-read-secured"},
		{"undeclared", "optional", 1, "write-optional-while-read-undeclared"},
		{"optional", "public", 0, ""},
		{"public", "optional", 0, ""},
		{"optional", "undeclared", 0, ""},
		{"optional", "optional", 0, ""},
	}
	for _, tc := range cases {
		found := FindAsymmetries([]models.OperationSecurity{
			op("GET", "/users", tc.read),
			op("PUT", "/users/{id}", tc.write),
		})
		if len(found) != tc.want {
			t.Errorf("%s read / %s write: n=%d, want %d (%+v)", tc.read, tc.write, len(found), tc.want, found)
			continue
		}
		if tc.want == 1 && found[0].Kind != tc.kind {
			t.Errorf("%s/%s kind=%q, want %q", tc.read, tc.write, found[0].Kind, tc.kind)
		}
	}
}

func TestWave5CParamSpellings(t *testing.T) {
	for _, write := range []string{
		"/users/:id+", "/users/:id*", "/users/:id+.json",
		"/users/:id-:slug", "/users/{id:\\d+}", "/users/{id:\\w+}",
		"/users/{;id}", "/users/{;id*}", "/users{/id}",
		"/users/{?id}", "/users{#id}", "/users{&id}",
		"/users/{.id}", "/users/{+id}", "/users/:id%2B",
	} {
		found := FindAsymmetries([]models.OperationSecurity{
			op("GET", "/users", "secured"),
			op("PUT", write, "public"),
		})
		if len(found) != 1 {
			t.Errorf("write %q: n=%d, want 1 (%+v)", write, len(found), found)
		}
	}
	// A token-shaped name inside an operator template or a
	// regex constraint still never reaches the report.
	token := strings.Repeat("aB3", 12)
	for _, write := range []string{"/users/{;" + token + "}", "/users/{id:" + token + "}"} {
		found := FindAsymmetries([]models.OperationSecurity{
			op("GET", "/users", "secured"),
			op("PUT", write, "public"),
		})
		if len(found) != 1 || strings.Contains(found[0].Path, token) || strings.Contains(found[0].Detail(), token) {
			t.Errorf("write with token name: %+v", found)
		}
	}
	// Detail is a boundary too: a hand-built asymmetry
	// carrying a token segment must not print it.
	a := Asymmetry{Path: "/users/" + token, ReadMethod: "GET", ReadState: "secured",
		WriteMethod: "PUT", WriteState: "public"}
	if strings.Contains(a.Detail(), token) {
		t.Fatalf("hand-built asymmetry leaked token: %q", a.Detail())
	}
	if !strings.Contains(a.Detail(), "/users/{redacted}") {
		t.Fatalf("detail lost route shape: %q", a.Detail())
	}
}
