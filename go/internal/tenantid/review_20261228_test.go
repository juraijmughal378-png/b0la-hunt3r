package tenantid

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 adversarial wave B: successes were
// pooled across the whole entry, so one identity's
// accepted tenant plus its REFUSED second tenant (the
// check working) still read as tenant_id_varies — the
// 2026-12-27 outcome gate only handled all-refused.
func TestReview20261228RefusedSecondTenantNotVaries(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/projects?tenant_id=2", 403, ""),
		ex("bob", "GET", "http://lab/api/projects?tenant_id=2", 200, ""),
	}))
	if e.Verdict != VerdictClientSupplied || e.MaxDistinct != 2 {
		t.Fatalf("entry = %+v, want client_supplied/2", e)
	}
	// Positive control: both values accepted for one
	// identity still varies.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/projects?tenant_id=2", 200, ""),
	}))
	if e.Verdict != VerdictVaries {
		t.Fatalf("control entry = %+v, want varies", e)
	}
}
