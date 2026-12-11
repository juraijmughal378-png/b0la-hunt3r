package fieldvis

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were Detail's differs and
// uniform sentences, templateOf's unparseable URL,
// fieldPaths' empty body and depth cap, and the
// sort's template tiebreak.
func TestDetailEveryVerdict(t *testing.T) {
	cases := []struct {
		tmpl Template
		want string
	}{
		{Template{Method: "GET", Template: "/api/users/{id}", Verdict: VerdictSensitive, SensitiveFields: []string{"ssn"}},
			"served sensitive-named field(s) ssn"},
		{Template{Method: "GET", Template: "/api/users/{id}", Verdict: VerdictDiffers, Identities: []string{"alice", "bob"}},
			"served different field sets to different identities (alice, bob)"},
		{Template{Method: "GET", Template: "/api/users/{id}", Verdict: VerdictUniform},
			"served the same fields to every identity and none is sensitive-named"},
	}
	for _, tc := range cases {
		if got := tc.tmpl.Detail(); !strings.Contains(got, tc.want) {
			t.Errorf("Detail(%s) = %q, want %q", tc.tmpl.Verdict, got, tc.want)
		}
	}
}

func TestTemplateOfUnparseable(t *testing.T) {
	if got := templateOf("://bad url"); got != "/" {
		t.Fatalf("unparseable = %q, want /", got)
	}
}

func TestFieldPathsDepthCapAndEmpty(t *testing.T) {
	if got := fieldPaths(""); len(got) != 0 {
		t.Fatalf("empty body = %v, want empty", got)
	}
	// Seven nested objects: depth 6 records the
	// first six levels' field paths only.
	deep := strings.Repeat(`{"a":`, 7) + `"x"` + strings.Repeat(`}`, 7)
	paths := fieldPaths(deep)
	if len(paths) != 6 {
		t.Fatalf("deep paths = %v, want 6", paths)
	}
}

func TestSortTemplateTiebreak(t *testing.T) {
	templates := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/z/docs", 200, `{"title": "a"}`),
		ex("alice", "GET", "https://api.example.test/a/docs", 200, `{"title": "a"}`),
	})
	if len(templates) != 2 {
		t.Fatalf("templates = %d, want 2", len(templates))
	}
	// Both uniform (same rank): template order decides.
	if templates[0].Template != "/a/docs" || templates[1].Template != "/z/docs" {
		t.Fatalf("order = %s, %s", templates[0].Template, templates[1].Template)
	}
}
