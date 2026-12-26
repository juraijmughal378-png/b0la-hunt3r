package tenantid

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage tests for the branches the main suite does
// not reach: scalar value shapes, both Detail verdicts,
// nested body fields, and unparseable URLs.

func TestDetailBothVerdicts(t *testing.T) {
	varies := Entry{Template: "/api/projects", Field: "tenant_id", Location: LocationQuery, Verdict: VerdictVaries, MaxDistinct: 3}
	if d := varies.Detail(); !strings.Contains(d, "3 distinct values") || !strings.Contains(d, "must confirm") {
		t.Fatalf("varies detail: %s", d)
	}
	fixed := Entry{Template: "/api/projects", Field: "tenant_id", Location: LocationBody, Verdict: VerdictClientSupplied}
	if d := fixed.Detail(); !strings.Contains(d, "single value") || !strings.Contains(d, "derived from the session") {
		t.Fatalf("fixed detail: %s", d)
	}
}

func TestBodyTenantFieldValueShapes(t *testing.T) {
	// Bool and float tenant values are comparable scalars.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/projects", 200, `{"tenant_id": true}`),
		ex("alice", "POST", "http://lab/api/projects", 200, `{"tenant_id": 7.5}`),
		ex("bob", "POST", "http://lab/api/projects", 200, `{"tenant_id": false}`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	// MaxDistinct is per identity: alice sent true and
	// 7.5 (2 values), bob sent false (1).
	if entries[0].MaxDistinct != 2 || len(entries[0].Identities) != 2 {
		t.Fatalf("distinct=%d identities=%v want 2 and 2: %+v", entries[0].MaxDistinct, entries[0].Identities, entries[0])
	}
	// A non-scalar object tenant value is not recorded.
	// (Array values are recorded per scalar element since
	// 2026-12-19 — see the hardening test.)
	none := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/projects", 200, `{"tenant_id": {"id": 1}}`),
	})
	if len(none) != 0 {
		t.Fatalf("non-scalar values recorded: %+v", none)
	}
	// Empty and invalid bodies carry no fields.
	for _, body := range []string{"", "not json", `{"other": 1}`} {
		if got := Analyze([]models.Exchange{
			ex("alice", "POST", "http://lab/api/projects", 200, body),
		}); len(got) != 0 {
			t.Fatalf("body %q produced entries: %+v", body, got)
		}
	}
}

func TestBodyTenantFieldsNestedArray(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/projects", 200,
			`{"items": [{"tenant_id": "t1"}, {"tenant_id": "t2"}]}`),
	})
	e := only(t, entries)
	if e.MaxDistinct != 2 || e.Location != LocationBody {
		t.Fatalf("entry=%+v", e)
	}
}

func TestTemplateOfUnparseable(t *testing.T) {
	if got := templateOf("://bad"); got != "/" {
		t.Fatalf("template=%q", got)
	}
	if got := templateOf("http://lab/api/users/550e8400-e29b-41d4-a716-446655440000"); got != "/api/users/{id}" {
		t.Fatalf("template=%q", got)
	}
}

func TestFixedTenantDetailViaAnalyze(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=9", 200, ""),
	}))
	if e.Verdict != VerdictClientSupplied {
		t.Fatalf("verdict=%s", e.Verdict)
	}
	if d := e.Detail(); !strings.Contains(d, "single value") {
		t.Fatalf("detail: %s", d)
	}
}
