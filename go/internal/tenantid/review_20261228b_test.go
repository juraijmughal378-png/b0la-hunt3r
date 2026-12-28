package tenantid

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 wave AB: grouping was host-scoped
// but scheme-blind, so http://lab and https://lab (two
// origins, possibly two apps) pooled and fabricated a
// tenant_id_varies verdict from one value on each.
func TestReview20261228bSchemeNotPooled(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=1", 200, ""),
		ex("alice", "GET", "https://lab/api/projects?tenant_id=2", 200, ""),
	})
	for _, e := range entries {
		if e.Verdict == VerdictVaries {
			t.Fatalf("cross-scheme entry varies: %+v (all %v)", e, entries)
		}
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %v, want 2 (one per origin)", entries)
	}
	// Positive control: same origin, default-port
	// spelling, still varies.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://lab/api/projects?tenant_id=1", 200, ""),
		ex("alice", "GET", "https://lab:443/api/projects?tenant_id=2", 200, ""),
	}))
	if e.Verdict != VerdictVaries {
		t.Fatalf("control entry = %+v, want varies", e)
	}
}
