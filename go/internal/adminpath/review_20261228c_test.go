package adminpath

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 wave AO: a percent-encoded host
// (https://%61pp.test) is the same origin as its decoded
// spelling (https://app.test) to a browser, but net/url
// rejects the escape in a host, so originOf returned ""
// and the route split from its plain spelling — a refusal
// on one spelling could not be seen beside a success on
// the other.
func TestReview20261228cPercentEncodedHostOrigin(t *testing.T) {
	routes := Analyze([]models.Exchange{
		ex("alice", "GET", "https://%61pp.test/admin/users", 200),
		ex("bob", "GET", "https://app.test/admin/users", 403),
	})
	r := only(t, routes)
	if r.Hits != 2 || r.Successes != 1 || r.Refusals != 1 {
		t.Fatalf("percent-encoded host split the route: %+v", r)
	}
	if r.Verdict != VerdictRefused {
		t.Errorf("verdict = %s, want refused (read success beside a refusal)", r.Verdict)
	}
	// Positive controls: a percent-encoded host that decodes
	// to a different host stays a separate origin, and the
	// plain spelling alone still inventories as open.
	routes = Analyze([]models.Exchange{
		ex("alice", "GET", "https://%62pp.test/admin/users", 200),
		ex("bob", "GET", "https://app.test/admin/users", 403),
	})
	if len(routes) != 2 {
		t.Errorf("distinct decoded hosts merged: %+v", routes)
	}
	r = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.test/admin/users", 200),
	}))
	if r.Verdict != VerdictOpen {
		t.Errorf("plain host verdict = %s, want open", r.Verdict)
	}
}
