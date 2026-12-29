package workflow

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane BG third pass: duplicate scope keys
// (?tenant=acme&tenant=globex) resolve by order at every
// parser (first-wins or last-wins), so the opposite order
// names the opposite tenant under either rule. Sorting
// the scope values into a set merged the two orders into
// one object and fabricated a cross-identity verdict.
func TestReview20261229cDuplicateTenantOrderScopesObject(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST",
			"https://h.test/orders/1001/cancel?tenant=acme&tenant=globex", 200),
		ex("bob", "POST",
			"https://h.test/orders/1001/cancel?tenant=globex&tenant=acme", 200),
	})
	if len(entries) != 1 || entries[0].Verdict == VerdictCrossServed ||
		entries[0].CrossObjects != 0 || entries[0].DistinctObjects != 2 {
		t.Fatalf("opposite duplicate-tenant orders must not cross: %+v", entries)
	}
	// Positive controls: the same duplicate order still
	// crosses; a duplicated identical value is the plain
	// scope; and distinct scope names in either query
	// order are still one scope (only the order within
	// one duplicated name is semantic).
	for _, pair := range [][2]string{
		{"https://h.test/orders/1001/cancel?tenant=acme&tenant=globex",
			"https://h.test/orders/1001/cancel?tenant=acme&tenant=globex"},
		{"https://h.test/orders/1001/cancel?tenant=acme&tenant=acme",
			"https://h.test/orders/1001/cancel?tenant=acme"},
		{"https://h.test/orders/1001/cancel?tenant=acme&workspace=main",
			"https://h.test/orders/1001/cancel?workspace=main&tenant=acme"},
		{"https://h.test/orders/1001/cancel?tenant=acme",
			"https://h.test/orders/1001/cancel?tenant=acme"},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", pair[0], 200),
			ex("bob", "POST", pair[1], 200),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictCrossServed ||
			entries[0].CrossObjects != 1 || entries[0].DistinctObjects != 1 {
			t.Fatalf("same scope/object must still cross: %s vs %s -> %+v",
				pair[0], pair[1], entries)
		}
	}
}
