package adminpath

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AC 2026-12-25: a refusal on one origin must not mask
// an open privileged route on another (sibling tenantid /
// methodmix / enumeration origin rule), and Detail must not
// assert evidence a hand-built route does not carry.
func TestLaneACOriginSeparation(t *testing.T) {
	routes := Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.lab/api/admin/users", 200),
		ex("bob", "GET", "https://b.lab/api/admin/users", 403),
		ex("alice", "GET", "https://A.lab.:443/api/admin/users", 200),
		ex("alice", "GET", "http://a.lab/api/admin/users", 403),
	})
	if len(routes) != 3 {
		t.Fatalf("routes = %d %+v, want 3 origins", len(routes), routes)
	}
	byVerdict := map[string]int{}
	for _, r := range routes {
		byVerdict[r.Verdict]++
		if r.Verdict == VerdictOpen && (r.Successes != 2 || r.Refusals != 0 || r.Hits != 2) {
			t.Fatalf("open route merged across origins: %+v", r)
		}
	}
	if byVerdict[VerdictOpen] != 1 || byVerdict[VerdictRefused] != 2 {
		t.Fatalf("verdicts = %v routes=%+v", byVerdict, routes)
	}
}

func TestLaneACDetailEvidenceGuards(t *testing.T) {
	open := Route{Template: "/api/admin/users", Segment: "admin", Verdict: VerdictOpen}.Detail()
	if strings.Contains(open, "served 0 success") || strings.Contains(open, "no evidence of a role check") {
		t.Fatalf("evidence-free open Detail asserts a signal: %q", open)
	}
	refused := Route{Template: "/api/admin/users", Segment: "admin", Verdict: VerdictRefused, Refusals: -2}.Detail()
	if strings.Contains(refused, "refused -2") || strings.Contains(refused, "some check exists") {
		t.Fatalf("evidence-free refused Detail asserts a check: %q", refused)
	}
}

// Colon custom-method first segment must not dodge the
// inventory via net/url's invalid-port rejection, and the
// segment stays route structure in the template.
func TestLaneACColonCustomMethod(t *testing.T) {
	r := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/admin:reset", 200),
	}))
	if r.Template != "/admin:reset" || r.Segment != "admin" || r.Verdict != VerdictOpen {
		t.Fatalf("route = %+v", r)
	}
}
