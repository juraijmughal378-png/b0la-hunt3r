package tenantid

// Hardening wave 49 (2026-12-17): identity padding dodging
// the varies verdict, semicolon query separators, form
// bodies, numeric/empty/padded value equivalence, template
// matrix/control leakage.

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave49IdentityPaddingCannotDodgeVaries(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex(" alice ", "GET", "http://lab/api/p?tenant_id=1", 200, ""),
		ex("alice\nFAKE", "GET", "http://lab/api/p?tenant_id=2", 200, ""),
		ex("alice\u200b", "GET", "http://lab/api/p?tenant_id=1", 200, ""),
	}))
	if e.Verdict != VerdictVaries || e.MaxDistinct != 2 {
		t.Fatalf("entry = %+v, want varies with 2 distinct", e)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice"}) {
		t.Fatalf("identities = %q, want [alice]", e.Identities)
	}
	if _, ok := e.DistinctByID["alice"]; !ok || len(e.DistinctByID) != 1 {
		t.Fatalf("distinct = %v, want one alice key", e.DistinctByID)
	}
}

func TestWave49SemicolonQueryAndFormBody(t *testing.T) {
	// A semicolon separator must not drop the tenant pair
	// beside it, and a form-encoded body carries the tenant
	// from the client exactly like a JSON body does.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p?a=1;tenant_id=2", 200, ""),
	}))
	if e.Location != LocationQuery || e.Hits != 1 {
		t.Fatalf("entry = %+v, want one query hit", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200, "tenant_id=2&x=1"),
		ex("alice", "POST", "http://lab/api/p", 200, "x=1;tenant_id=3"),
	}))
	if e.Location != LocationBody || e.Verdict != VerdictVaries {
		t.Fatalf("entry = %+v, want body varies", e)
	}
	// Prose and markup mentioning the field are not form data.
	for _, body := range []string{
		"the tenant_id=2 setting is documented here",
		"<x>tenant_id=2</x>",
		`"tenant_id=2"`,
	} {
		if entries := Analyze([]models.Exchange{
			ex("alice", "POST", "http://lab/api/p", 200, body),
		}); len(entries) != 0 {
			t.Fatalf("body %q produced %+v, want none", body, entries)
		}
	}
}

func TestWave49ValueEquivalence(t *testing.T) {
	// 1.0 and 1 are one numeric tenant; an empty or
	// whitespace-only value is no tenant at all; padding
	// around a value does not mint a second tenant.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":1.0}`),
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":1}`),
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":1e2}`),
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":100}`),
	}))
	if e.MaxDistinct != 2 {
		t.Fatalf("entry = %+v, want 2 distinct numeric tenants", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p?tenant_id=", 200, ""),
		ex("alice", "GET", "http://lab/api/p?tenant_id=%20%20", 200, ""),
		ex("alice", "GET", "http://lab/api/p?tenant_id=%201%20", 200, ""),
		ex("alice", "GET", "http://lab/api/p?tenant_id=1", 200, ""),
	}))
	if e.Verdict != VerdictClientSupplied || e.MaxDistinct != 1 || e.Hits != 2 {
		t.Fatalf("entry = %+v, want one supplied tenant in 2 hits", e)
	}
}

func TestWave49TemplateMatrixAndControl(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/things;jsessionid=SHORTSECRET?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/things?tenant_id=1", 200, ""),
	}))
	if e.Template != "/api/things" || e.Hits != 2 {
		t.Fatalf("entry = %+v, want aggregated /api/things", e)
	}
	if strings.Contains(e.Template+e.Detail(), "SHORTSECRET") {
		t.Fatalf("matrix value leaked: %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/%0aFAKE?tenant_id=1", 200, ""),
	}))
	if strings.Contains(e.Template, "\n") || strings.Contains(e.Detail(), "\n") {
		t.Fatalf("control leaked into %+v", e)
	}
}

func TestWave49DeterminismAndHuge(t *testing.T) {
	exchanges := []models.Exchange{
		ex("bob", "GET", "http://lab/api/p?org_id=9", 200, ""),
		ex("alice", "GET", "http://lab/api/p?tenant_id=1", 403, ""),
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":"t1"}`),
	}
	a := Analyze(exchanges)
	reversed := []models.Exchange{exchanges[2], exchanges[1], exchanges[0]}
	if b := Analyze(reversed); !reflect.DeepEqual(a, b) {
		t.Fatalf("reversed input differs:\n%+v\n%+v", a, b)
	}
	// A huge non-JSON body is not scanned as form data
	// pair by pair forever; it simply yields nothing.
	big := strings.Repeat("x", 1<<20)
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200, big),
	}); len(entries) != 0 {
		t.Fatalf("huge body produced %+v", entries)
	}
}
