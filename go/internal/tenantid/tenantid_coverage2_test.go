package tenantid

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were bodyTenantFields' depth cap
// and the sort's template/field/location tiebreaks.
func TestBodyTenantFieldsDepthCap(t *testing.T) {
	// A tenant field nested 6 objects deep is past the
	// walk bound (depth 6) and is not collected.
	deep := strings.Repeat(`{"a":`, 6) + `{"tenant_id": "t-1"}` + strings.Repeat(`}`, 6)
	if got := bodyTenantFields(deep); len(got) != 0 {
		t.Fatalf("over-deep fields = %v, want none", got)
	}
	// Five deep is still collected.
	shallow := strings.Repeat(`{"a":`, 5) + `{"tenant_id": "t-1"}` + strings.Repeat(`}`, 5)
	if got := bodyTenantFields(shallow); len(got["tenant_id"]) != 1 {
		t.Fatalf("depth-5 fields = %v", got)
	}
}

func TestSortTemplateFieldLocationTiebreaks(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Same verdict (client-supplied), same template
		// and field, two locations: body < query.
		ex("alice", "GET", "https://api.example.test/v1/docs?tenant_id=t-1", 200, ""),
		ex("alice", "POST", "https://api.example.test/v1/docs", 200, `{"tenant_id": "t-1"}`),
		// Same template, other field: field order decides.
		ex("alice", "GET", "https://api.example.test/v1/docs?org_id=o-1", 200, ""),
		// Other template: template order decides.
		ex("alice", "GET", "https://api.example.test/v1/zdocs?tenant_id=t-1", 200, ""),
	})
	if len(entries) != 4 {
		t.Fatalf("entries = %d, want 4: %+v", len(entries), entries)
	}
	if entries[0].Template != "/v1/docs" || entries[0].Field != "org_id" {
		t.Fatalf("first = %s %s", entries[0].Template, entries[0].Field)
	}
	if entries[1].Field != "tenant_id" || entries[1].Location != LocationBody {
		t.Fatalf("second = %s %s", entries[1].Field, entries[1].Location)
	}
	if entries[2].Field != "tenant_id" || entries[2].Location != LocationQuery {
		t.Fatalf("third = %s %s", entries[2].Field, entries[2].Location)
	}
	if entries[3].Template != "/v1/zdocs" {
		t.Fatalf("fourth = %s", entries[3].Template)
	}
}
