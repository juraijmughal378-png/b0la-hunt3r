package workflow

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave AQ (2026-12-28): slug tenant scope spelled with
// the conventional _id suffix (tenant_id=acme,
// workspaceId=acme) was not recognised as scope, so two
// tenants' same-numbered orders merged into a fabricated
// cross-identity verdict — the tenant= spelling fixed
// earlier today, one suffix later.
func TestReview20261228TenantIDSlugScopesObject(t *testing.T) {
	for _, pair := range [][2]string{
		{"https://h.test/tenant_id=acme/orders/1001/cancel",
			"https://h.test/tenant_id=globex/orders/1001/cancel"},
		{"https://h.test/workspaceId=acme/orders/1001/cancel",
			"https://h.test/workspaceId=globex/orders/1001/cancel"},
		{"https://h.test/orders/1001/cancel;org-id=acme",
			"https://h.test/orders/1001/cancel;org-id=globex"},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", pair[0], 200),
			ex("bob", "POST", pair[1], 200),
		})
		if len(entries) != 1 || entries[0].Verdict == VerdictCrossServed ||
			entries[0].CrossObjects != 0 || entries[0].DistinctObjects != 2 {
			t.Fatalf("distinct tenants must not cross: %s vs %s -> %+v",
				pair[0], pair[1], entries)
		}
	}
	// Positive control: the same tenant_id scope, same
	// object, two identities still crosses.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://h.test/tenant_id=acme/orders/1001/cancel", 200),
		ex("bob", "POST", "https://h.test/tenant_id=acme/orders/1001/cancel", 200),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossServed ||
		entries[0].CrossObjects != 1 || entries[0].DistinctObjects != 1 {
		t.Fatalf("same tenant/object must still cross: %+v", entries)
	}
	// Quiet lookalike: a per-identity session_id slug is
	// not ancestor scope and must not split the object.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://h.test/session_id=aaa/orders/1001/cancel", 200),
		ex("bob", "POST", "https://h.test/session_id=bbb/orders/1001/cancel", 200),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossServed ||
		entries[0].DistinctObjects != 1 {
		t.Fatalf("session_id must not scope the object: %+v", entries)
	}
}
