package tenantid

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane R adversarial review, 2026-12-23. Each case was
// confirmed against the pre-fix code first.

func TestReviewRValueSpellingsOneTenant(t *testing.T) {
	// Numeric spellings of one tenant fabricated the
	// varies verdict: string/query values were never
	// canonicalised the way JSON numbers were.
	// Fullwidth digits in a body string are tenant 42 too
	// (body is its own entry, one distinct value).
	for _, e := range Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":"４２"}`),
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":42}`),
	}) {
		if e.MaxDistinct != 1 {
			t.Fatalf("entry = %+v, want fullwidth/numeric merged", e)
		}
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p?tenant_id=042", 200, ""),
		ex("alice", "GET", "http://lab/api/p?tenant_id=42", 200, ""),
		ex("alice", "GET", "http://lab/api/p?tenant_id=%2B42", 200, ""),
		ex("alice", "GET", "http://lab/api/p?tenant_id=42.0", 200, ""),
		ex("alice", "GET", "http://lab/api/p?tenant_id=43", 200, ""),
	})
	e := only(t, entries)
	if e.MaxDistinct != 2 || e.Verdict != VerdictVaries {
		t.Fatalf("entry = %+v, want 42-spellings merged, 43 distinct", e)
	}
	// Braced and URN UUID spellings are the bare UUID.
	u := "aaaaaaaa-1111-4111-8111-111111111111"
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p?tenant_id={"+strings.ToUpper(u)+"}", 200, ""),
		ex("alice", "GET", "http://lab/api/p?tenant_id=urn:uuid:"+u, 200, ""),
		ex("alice", "GET", "http://lab/api/p?tenant_id="+u, 200, ""),
	}))
	if e.MaxDistinct != 1 || e.Verdict != VerdictClientSupplied {
		t.Fatalf("entry = %+v, want one UUID tenant", e)
	}
	// Generic slugs stay case-sensitive (pinned behaviour).
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p?tenant_id=Acme", 200, ""),
		ex("alice", "GET", "http://lab/api/p?tenant_id=acme", 200, ""),
	}))
	if e.MaxDistinct != 2 {
		t.Fatalf("entry = %+v, want slug case distinct", e)
	}
}

func TestReviewRDuplicateJSONKeysBothCount(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":1,"tenant_id":2}`),
	}))
	if e.Hits != 2 || e.MaxDistinct != 2 || e.Verdict != VerdictVaries {
		t.Fatalf("entry = %+v, want both duplicate-key tenants", e)
	}
	// Same value twice is one tenant, two hits.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":1,"tenant_id":1}`),
	}))
	if e.Hits != 2 || e.MaxDistinct != 1 {
		t.Fatalf("entry = %+v, want one tenant in two hits", e)
	}
}

func TestReviewRHeaderTenantPresenceOnly(t *testing.T) {
	hdr := func(name, value string) models.Exchange {
		return models.Exchange{
			IdentityLabel: "alice", Method: "GET",
			URL: "http://lab/api/p", Status: 200,
			RequestHeaders: []models.HeaderRecord{
				{Name: name, Present: true, Value: value},
				{Name: name, Present: true, Value: value},
			},
		}
	}
	// X-Tenant-Id was invisible: header capture records
	// presence, and the inventory ignored it entirely.
	entries := Analyze([]models.Exchange{
		hdr("x-tenant-id", ""), hdr("Tenant-Id", ""),
		// A smuggled value must not mint a distinct count.
		hdr("x-tenant-id", "tenant-99"),
	})
	e := only(t, entries)
	if e.Location != LocationHeader || e.Hits != 3 ||
		e.MaxDistinct != 0 || len(e.DistinctByID) != 0 ||
		e.Verdict != VerdictClientSupplied {
		t.Fatalf("entry = %+v, want presence-only header entry", e)
	}
	if !strings.Contains(e.Detail(), "value is not recorded") ||
		strings.Contains(e.Detail(), "tenant-99") {
		t.Fatalf("detail = %q", e.Detail())
	}
	// Non-tenant and absent headers stay quiet.
	if got := Analyze([]models.Exchange{
		hdr("x-request-id", ""),
		{IdentityLabel: "alice", Method: "GET", URL: "http://lab/api/p",
			Status: 200, RequestHeaders: []models.HeaderRecord{
				{Name: "x-tenant-id", Present: false}}},
	}); len(got) != 0 {
		t.Fatalf("entries = %+v, want none", got)
	}
}

func TestReviewREncodedSlashTemplateAndUUIDField(t *testing.T) {
	// %2F forged a nested template and merged routes.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/42%2Fexport?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/documents/42/export?tenant_id=1", 200, ""),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want encoded-slash route kept separate", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Template, "42") {
			t.Fatalf("template leaked segment: %+v", e)
		}
	}
	// tenant_uuid names the same selector.
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p?tenant_uuid=1", 200, ""),
		ex("alice", "GET", "http://lab/api/p?org_uuid=2", 200, ""),
	}); len(got) != 2 {
		t.Fatalf("tenant_uuid/org_uuid entries = %+v, want 2", got)
	}
	// Response-body tenant is server-derived, not
	// client-supplied: never inventoried (pin).
	resp := ex("alice", "GET", "http://lab/api/p", 200, "")
	resp.ResponseBody = `{"tenant_id": 7}`
	if got := Analyze([]models.Exchange{resp}); len(got) != 0 {
		t.Fatalf("response tenant inventoried: %+v", got)
	}
}
