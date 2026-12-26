package tenantid

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-6 review: math-bold identity twin split one identity, so
// its two tenant values read as two identities' single values and
// the varies verdict was hidden.
func TestReviewIdentityTwinVaries(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=1", 200, ""),
		ex("𝐚lice", "GET", "http://lab/api/projects?tenant_id=2", 200, ""),
	}))
	if e.Verdict != VerdictVaries || e.MaxDistinct != 2 {
		t.Fatalf("entry = %+v, want varies/2", e)
	}
	// Positive control: two real identities stay single-value.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=1", 200, ""),
		ex("bob", "GET", "http://lab/api/projects?tenant_id=2", 200, ""),
	}))
	if e.Verdict != VerdictClientSupplied {
		t.Fatalf("control entry = %+v", e)
	}
}

// Secret-shaped / comma-forging identity labels printed verbatim
// in Identities (whsec_ prefix was unknown; comma forged a list).
func TestReviewSecretAndCommaLabelsRedacted(t *testing.T) {
	for _, label := range []string{
		"whsec_" + strings.Repeat("x", 24), "alice,bob", "password=hunter2x",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex(label, "GET", "http://lab/api/projects?tenant_id=1", 200, ""),
		}))
		for _, id := range e.Identities {
			if strings.Contains(id, "whsec_") || strings.Contains(id, ",") ||
				strings.Contains(id, "hunter2x") {
				t.Errorf("label %q printed as %q", label, id)
			}
		}
	}
}

// A Cyrillic-homograph host pooled with the Latin host it
// imitates, fabricating a varies verdict across two origins.
func TestReviewHomographHostNotPooled(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://api.example.com/projects?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://аpi.example.com/projects?tenant_id=2", 200, ""),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want 2 origins", entries)
	}
	for _, e := range entries {
		if e.Verdict == VerdictVaries {
			t.Fatalf("cross-origin varies fabricated: %+v", e)
		}
	}
	// Positive control: fullwidth spelling of one host still pools.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://api.example.com/projects?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://ａpi.example.com/projects?tenant_id=2", 200, ""),
	}))
	if e.Verdict != VerdictVaries {
		t.Fatalf("control entry = %+v, want varies", e)
	}
}

// Hand-built Detail claimed varies its own DistinctByID refutes.
func TestReviewHandBuiltDetailDistinctGuard(t *testing.T) {
	e := Entry{Template: "/projects", Field: "tenant_id",
		Location: LocationQuery, Verdict: VerdictVaries, MaxDistinct: 2,
		DistinctByID: map[string]int{"alice": 1}}
	if strings.Contains(e.Detail(), "distinct values") {
		t.Errorf("unsupported varies claim: %q", e.Detail())
	}
	e.DistinctByID["alice"] = 2 // positive control
	if !strings.Contains(e.Detail(), "2 distinct values") {
		t.Errorf("supported varies suppressed: %q", e.Detail())
	}
}
