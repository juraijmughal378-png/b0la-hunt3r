package methodmix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were Detail's open and refused
// sentences, templateOf's unparseable URL, and the
// sort's template tiebreak.
func TestDetailEveryVerdict(t *testing.T) {
	cases := []struct {
		entry Entry
		want  string
	}{
		{Entry{Template: "/v1/docs/{id}", Verdict: VerdictAsymmetry,
			Methods: []MethodStat{{Method: "GET", Refusals: 1}, {Method: "PROPFIND", Successes: 1, Unusual: true}}},
			"refused a standard method but served unusual method(s) PROPFIND"},
		{Entry{Template: "/v1/docs/{id}", Verdict: VerdictOpen,
			Methods: []MethodStat{{Method: "PROPFIND", Successes: 1, Unusual: true}}},
			"served unusual method(s) PROPFIND with no standard-method refusal recorded"},
		{Entry{Template: "/v1/docs/{id}", Verdict: VerdictRefused,
			Methods: []MethodStat{{Method: "PROPFIND", Refusals: 1, Unusual: true}}},
			"saw unusual methods but none succeeded"},
	}
	for _, tc := range cases {
		if got := tc.entry.Detail(); !strings.Contains(got, tc.want) {
			t.Errorf("Detail(%s) = %q, want %q", tc.entry.Verdict, got, tc.want)
		}
	}
}

func TestTemplateOfUnparseable(t *testing.T) {
	if got := templateOf("://bad url"); got != "" {
		t.Fatalf("unparseable = %q, want empty (skipped, never merged with root)", got)
	}
}

func TestSortTemplateTiebreak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("PROPFIND", "https://api.example.test/z/docs", 200),
		ex("PROPFIND", "https://api.example.test/a/docs", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(entries))
	}
	// Both open (same rank), PROPFIND is unusual:
	// template order decides.
	if entries[0].Template != "/a/docs" || entries[1].Template != "/z/docs" {
		t.Fatalf("order = %s, %s", entries[0].Template, entries[1].Template)
	}
}
