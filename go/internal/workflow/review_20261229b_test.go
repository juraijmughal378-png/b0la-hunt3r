package workflow

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AO second pass: ancestor scope carried
// in a nested-wrapper query spelling (data[tenant]=acme,
// filter[tenant_id]=acme, data.tenant=acme — the nested
// params hash Rails/PHP/Spring parsers build) is the same
// object-space scope the plain ?tenant= spelling carries.
// Judging only the whole wrapped name merged two tenants'
// same-numbered orders into one object and fabricated a
// cross-identity verdict.
func TestReview20261229bWrappedTenantScopesObject(t *testing.T) {
	for _, pair := range [][2]string{
		{"https://h.test/orders/1001/cancel?data[tenant]=acme",
			"https://h.test/orders/1001/cancel?data[tenant]=globex"},
		{"https://h.test/orders/1001/cancel?filter[tenant_id]=acme",
			"https://h.test/orders/1001/cancel?filter[tenant_id]=globex"},
		{"https://h.test/orders/1001/cancel?data.tenant=acme",
			"https://h.test/orders/1001/cancel?data.tenant=globex"},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", pair[0], 200),
			ex("bob", "POST", pair[1], 200),
		})
		if len(entries) != 1 || entries[0].Verdict == VerdictCrossServed ||
			entries[0].CrossObjects != 0 || entries[0].DistinctObjects != 2 {
			t.Fatalf("distinct wrapped tenants must not cross: %s vs %s -> %+v",
				pair[0], pair[1], entries)
		}
	}
	// Positive controls: the same wrapped tenant, same
	// object, two identities still crosses; the wrapped
	// and plain spellings of one tenant are one scope;
	// and a wrapped per-identity session value never
	// scopes, so differing sessions still cross.
	for _, pair := range [][2]string{
		{"https://h.test/orders/1001/cancel?data[tenant]=acme",
			"https://h.test/orders/1001/cancel?data[tenant]=acme"},
		{"https://h.test/orders/1001/cancel?data[tenant]=acme",
			"https://h.test/orders/1001/cancel?tenant=acme"},
		{"https://h.test/orders/1001/cancel?data[session]=aaa",
			"https://h.test/orders/1001/cancel?data[session]=bbb"},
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
