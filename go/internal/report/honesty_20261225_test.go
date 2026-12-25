package report

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
)

// Wave4 Lane W (2026-12-25): a signal could disguise
// itself as a confirmed/authenticated finding in the
// triage report, and a split token hid behind its
// separators in the generic-token scrub.
func TestLaneWDisguisedVerdictNeutralised(t *testing.T) {
	evil := []signals.Signal{{
		Module: "oracle", Verdict: "CONFIRMED_BOLA_FINDING",
		Subject: "GET /x", Loud: true,
		Detail: "authenticatedFinding: true isFinding=true CONFIRMED",
	}}
	for name, out := range map[string]string{
		"md":   Markdown(evil, Meta{}),
		"html": HTML(evil, Meta{}),
	} {
		for _, banned := range []string{
			"CONFIRMED_BOLA_FINDING", "isFinding=true",
			"authenticatedFinding: true",
		} {
			if strings.Contains(out, banned) {
				t.Errorf("%s report still claims %q:\n%s", name, banned, out)
			}
		}
		if !strings.Contains(out, "unverified_BOLA_unverified") {
			t.Errorf("%s report missing neutralised verdict:\n%s", name, out)
		}
		if !strings.Contains(out, "Signals are not findings") {
			t.Errorf("%s report lost honesty banner", name)
		}
	}
	// Ordinary verdicts and prose are untouched.
	plain := []signals.Signal{{
		Module: "adminpath", Verdict: "privileged_route_open",
		Subject: "GET /admin", Detail: "served; fix if confirmed",
		Loud: true,
	}}
	if out := Markdown(plain, Meta{}); !strings.Contains(out,
		"privileged_route_open") || !strings.Contains(out,
		"fix if confirmed") {
		t.Errorf("ordinary signal mangled:\n%s", out)
	}
}

func TestLaneWSplitTokenScrubbed(t *testing.T) {
	found := []signals.Signal{{
		Module: "m", Verdict: "v", Subject: "GET /x",
		Detail: "token Ab3-xY9-pQ7-mN2-kL5-jH8-gF6 end",
	}}
	out := Markdown(found, Meta{})
	if strings.Contains(out, "Ab3-xY9") {
		t.Errorf("split token leaked into report:\n%s", out)
	}
	// Route slugs stay readable.
	slug := []signals.Signal{{
		Module: "m", Verdict: "v", Subject: "GET /x",
		Detail: "route get-user-by-id-list-page served",
	}}
	if out := Markdown(slug, Meta{}); !strings.Contains(out,
		"get-user-by-id-list-page") {
		t.Errorf("slug mangled:\n%s", out)
	}
}
