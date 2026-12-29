package workflow

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane T: ancestor scope carried in the
// query (?tenant=acme) is the same object-space scope
// the 2026-12-28 fix honoured in a name=value segment
// and a matrix parameter. Ignoring the query spelling
// merged two tenants' same-numbered orders into one
// object and fabricated a cross-identity verdict. The
// query still names neither the object nor the
// transition; it only scopes, exactly like the path
// spellings.
func TestReview20261229QueryTenantScopesObject(t *testing.T) {
	for _, pair := range [][2]string{
		{"https://h.test/orders/1001/cancel?tenant=acme",
			"https://h.test/orders/1001/cancel?tenant=globex"},
		{"https://h.test/orders/1001/cancel?tenant_id=acme",
			"https://h.test/orders/1001/cancel?tenant_id=globex"},
		{"https://h.test/orders/1001/cancel?workspace=acme&x=1",
			"https://h.test/orders/1001/cancel?workspace=globex&x=1"},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", pair[0], 200),
			ex("bob", "POST", pair[1], 200),
		})
		if len(entries) != 1 || entries[0].Verdict == VerdictCrossServed ||
			entries[0].CrossObjects != 0 || entries[0].DistinctObjects != 2 {
			t.Fatalf("distinct query tenants must not cross: %s vs %s -> %+v",
				pair[0], pair[1], entries)
		}
	}
	// Positive controls: the same query tenant, same
	// object, two identities still crosses; the same
	// scope spelled in both path and query is one scope,
	// not two; and a per-identity session value in the
	// query never scopes, so differing sessions still
	// cross.
	for _, pair := range [][2]string{
		{"https://h.test/orders/1001/cancel?tenant=acme",
			"https://h.test/orders/1001/cancel?tenant=acme"},
		{"https://h.test/tenant=acme/orders/1001/cancel?tenant=acme",
			"https://h.test/tenant=acme/orders/1001/cancel"},
		{"https://h.test/orders/1001/cancel?session=aaa",
			"https://h.test/orders/1001/cancel?session=bbb"},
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
