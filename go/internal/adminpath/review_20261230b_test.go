package adminpath

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane BK wave9 (2026-12-30), host-aggregation residual:
// net/url rejects an invalid port, so originOf returned ""
// for both hosts and the same privileged route on two
// distinct hosts collapsed into one record — a refusal on
// one host merged beside (and could mask) an open route
// on the other.
func TestReview20261230bInvalidPortHostsDoNotCollapse(t *testing.T) {
	routes := Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.lab:bad/admin/users", 200),
		ex("bob", "GET", "https://b.lab:bad/admin/users", 403),
	})
	if len(routes) != 2 {
		t.Fatalf("distinct invalid-port hosts collapsed: %+v, want 2 routes", routes)
	}
	byVerdict := map[string]Route{}
	for _, r := range routes {
		byVerdict[r.Verdict] = r
	}
	if open, ok := byVerdict[VerdictOpen]; !ok || open.Hits != 1 ||
		open.Successes != 1 || open.Refusals != 0 {
		t.Fatalf("open route merged across hosts: %+v", routes)
	}
	if refused, ok := byVerdict[VerdictRefused]; !ok || refused.Hits != 1 ||
		refused.Refusals != 1 || refused.Successes != 0 {
		t.Fatalf("refused route merged across hosts: %+v", routes)
	}
	// Scheme-relative spellings carry a host too.
	routes = Analyze([]models.Exchange{
		ex("alice", "GET", "//a.lab:bad/admin/users", 200),
		ex("bob", "GET", "//b.lab:bad/admin/users", 403),
	})
	if len(routes) != 2 {
		t.Fatalf("scheme-relative invalid-port hosts collapsed: %+v", routes)
	}
	// Positive controls: the same host with the same invalid
	// port still aggregates into one record, and a plain
	// host still inventories as open.
	r := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.lab:bad/admin/users", 200),
		ex("bob", "GET", "https://A.lab:bad/admin/users", 403),
	}))
	if r.Hits != 2 || r.Successes != 1 || r.Refusals != 1 ||
		r.Verdict != VerdictRefused {
		t.Fatalf("same invalid-port host split: %+v", r)
	}
	r = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.test/admin/users", 200),
	}))
	if r.Verdict != VerdictOpen || r.Template != "/admin/users" {
		t.Fatalf("positive control broken: %+v", r)
	}
}
