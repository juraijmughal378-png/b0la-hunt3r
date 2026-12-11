package shadow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// only uncovered branches were Detail's refused and
// inconclusive sentences (only the open sentence was
// pinned), pathTemplate's unparseable URL, and the
// sort's template/method tiebreaks.
func TestDetailRefusedAndInconclusive(t *testing.T) {
	refused := ShadowRoute{Method: "GET", Template: "/admin/panel", Hits: 2, Refusals: 2, Verdict: VerdictShadowRefused}
	if got := refused.Detail(); !strings.Contains(got, "refused 2 time(s)") || !strings.Contains(got, "not declared in the spec") {
		t.Fatalf("refused detail = %q", got)
	}
	inconc := ShadowRoute{Method: "GET", Template: "/v1/odd", Hits: 1, Verdict: VerdictShadowInconclusive}
	if got := inconc.Detail(); !strings.Contains(got, "neither success nor refusal") {
		t.Fatalf("inconclusive detail = %q", got)
	}
}

func TestPathTemplateUnparseable(t *testing.T) {
	tmpl, hasID := pathTemplate("://bad url")
	if tmpl != "/" || hasID {
		t.Fatalf("unparseable = %q, %v", tmpl, hasID)
	}
}

func TestSortTemplateAndMethodTiebreaks(t *testing.T) {
	spec := map[string]any{"paths": map[string]any{}}
	report := Analyze(spec, []models.Exchange{
		ex("alice", "GET", "https://api.example.test/zeta", 403),
		ex("alice", "POST", "https://api.example.test/alpha", 403),
		ex("alice", "GET", "https://api.example.test/alpha", 403),
	})
	if len(report.Shadow) != 3 {
		t.Fatalf("shadow = %d, want 3", len(report.Shadow))
	}
	// All refused (same severity): template first,
	// then method.
	if report.Shadow[0].Template != "/alpha" || report.Shadow[0].Method != "GET" {
		t.Fatalf("first = %s %s", report.Shadow[0].Method, report.Shadow[0].Template)
	}
	if report.Shadow[1].Template != "/alpha" || report.Shadow[1].Method != "POST" {
		t.Fatalf("second = %s %s", report.Shadow[1].Method, report.Shadow[1].Template)
	}
	if report.Shadow[2].Template != "/zeta" {
		t.Fatalf("third = %s", report.Shadow[2].Template)
	}
}
