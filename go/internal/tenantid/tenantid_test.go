package tenantid

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, body string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		RequestBody:   body,
		ResponseBody:  "{}",
	}
}

func only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestTenantIDVariesPerIdentity(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/projects?tenant_id=2", 200, ""),
	}))
	if e.Verdict != VerdictVaries || e.MaxDistinct != 2 || e.Location != LocationQuery {
		t.Fatalf("entry = %+v", e)
	}
}

func TestTenantIDClientSuppliedSingleValue(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=1", 200, ""),
		ex("bob", "GET", "http://lab/api/projects?tenant_id=2", 200, ""),
	}))
	if e.Verdict != VerdictClientSupplied {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.DistinctByID["alice"] != 1 || e.DistinctByID["bob"] != 1 {
		t.Fatalf("distinct = %v", e.DistinctByID)
	}
}

func TestBodyTenantField(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/invoices", 201, `{"orgId": 7, "amount": 50}`),
		ex("alice", "POST", "http://lab/api/invoices", 201, `{"orgId": 8, "amount": 60}`),
	}))
	if e.Location != LocationBody || e.Field != "orgId" || e.Verdict != VerdictVaries {
		t.Fatalf("entry = %+v", e)
	}
}

func TestNestedBodyTenantField(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/import", 200, `{"context": {"workspace_id": "w1"}}`),
	}))
	if e.Field != "workspace_id" {
		t.Fatalf("entry = %+v", e)
	}
}

func TestNonTenantFieldsIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?project_id=1&user_id=2", 200, `{"document_id": 3}`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestRefusalsCounted(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("bob", "GET", "http://lab/api/projects?account_id=9", 403, ""),
		ex("alice", "GET", "http://lab/api/projects?account_id=1", 200, ""),
	}))
	if e.Refusals != 1 || e.Successes != 1 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestTemplateCollapsesIDs(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/tenants/5/projects?company_id=1", 200, ""),
	}))
	if e.Template != "/api/tenants/{id}/projects" {
		t.Fatalf("template = %s", e.Template)
	}
}

func TestSeveritySort(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/aaa?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/zzz?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/zzz?tenant_id=2", 200, ""),
	})
	if len(entries) != 2 || entries[0].Verdict != VerdictVaries || entries[1].Verdict != VerdictClientSupplied {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestEmptyInput(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailMentionsClient(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/projects?tenant_id=2", 200, ""),
	}))
	if !strings.Contains(e.Detail(), "from the client") {
		t.Fatalf("detail = %q", e.Detail())
	}
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := []models.Exchange{}
	for i := 0; i < 100; i++ {
		id := fmt.Sprint(i)
		exchanges = append(exchanges,
			ex("alice", "GET", "http://lab/api/projects?tenant_id="+id, 200, ""),
			ex("bob", "POST", "http://lab/api/invoices", 201, `{"orgId": 7}`),
			ex("alice", "GET", "http://lab/api/documents/"+id, 200, ""),
			ex("bob", "GET", "http://lab/api/orders/"+id+"?account_id=2", 200, ""),
		)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(exchanges)
	}
}
