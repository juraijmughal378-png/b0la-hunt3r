package workflow

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave K (2026-12-28): a slug tenant scope carried as a
// name=value segment (or matrix parameter) is ancestor
// scope exactly like a numeric tenant ID. Dropping it
// merged two tenants' same-numbered orders into one
// object and fabricated a cross-identity verdict.
func TestReview20261228SlugTenantScopesObject(t *testing.T) {
	for _, pair := range [][2]string{
		{"https://h.test/tenant=acme/orders/1001/cancel",
			"https://h.test/tenant=globex/orders/1001/cancel"},
		{"https://h.test/orders/1001/cancel;tenant=acme",
			"https://h.test/orders/1001/cancel;tenant=globex"},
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
	// Positive control: the same tenant scope, same
	// object, two identities still crosses.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://h.test/tenant=acme/orders/1001/cancel", 200),
		ex("bob", "POST", "https://h.test/tenant=acme/orders/1001/cancel", 200),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossServed ||
		entries[0].CrossObjects != 1 || entries[0].DistinctObjects != 1 {
		t.Fatalf("same tenant/object must still cross: %+v", entries)
	}
}
