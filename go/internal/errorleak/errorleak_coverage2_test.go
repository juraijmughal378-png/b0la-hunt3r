package errorleak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were templateOf's unparseable
// URL, Detail's generic-error sentence, and the
// sort's template tiebreak.
func TestDetailEveryVerdict(t *testing.T) {
	leak := Entry{Template: "/api/x", Verdict: VerdictLeak, Categories: map[string]int{"stack_trace": 2}, LeakHits: 2, ErrorHits: 3}
	if got := leak.Detail(); !strings.Contains(got, "error responses matched leak categories stack_trace in 2 of 3 error(s)") {
		t.Fatalf("leak Detail = %q", got)
	}
	generic := Entry{Template: "/api/x", Verdict: VerdictGeneric, ErrorHits: 2}
	if got := generic.Detail(); !strings.Contains(got, "returned 2 error response(s) with no leak category matched") {
		t.Fatalf("generic Detail = %q", got)
	}
}

func TestTemplateOfUnparseable(t *testing.T) {
	if got := templateOf("://bad url"); got != "/" {
		t.Fatalf("unparseable = %q, want /", got)
	}
}

func TestSortTemplateTiebreak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("https://api.example.test/z/docs", 500, `{"error": "oops"}`),
		ex("https://api.example.test/a/docs", 500, `{"error": "oops"}`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(entries))
	}
	// Both generic (same rank): template order decides.
	if entries[0].Template != "/a/docs" || entries[1].Template != "/z/docs" {
		t.Fatalf("order = %s, %s", entries[0].Template, entries[1].Template)
	}
}
