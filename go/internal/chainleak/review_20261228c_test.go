package chainleak

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 wave AO third pass: identifier
// namespaces are per field. A value disclosed as one
// identity's order_id and later sent by another identity
// as its user_id is a numeric collision between
// namespaces, not a chained disclosure — usedValues
// already records the body/query field, but Analyze
// ignored it and matched on the bare value.
func TestReview20261228cFieldNamespaceMismatch(t *testing.T) {
	// Cross-namespace body use: no chain.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex("bob", "POST", "http://lab/profile", 200, `{"user_id":123456}`, `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("order_id disclosure chained to user_id use: %+v", entries)
	}
	// Cross-namespace query use: no chain either.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex("bob", "GET", "http://lab/users?user_id=123456", 200, "", `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("order_id disclosure chained to user_id query: %+v", entries)
	}
	// Bob's own disclosure under a different field does
	// not suppress a chain in the disclosed namespace,
	// and the entry names that namespace's source: carol
	// disclosed the value as user_id, alice as order_id;
	// bob's user_id use chains to carol, not alice.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex("carol", "GET", "http://lab/users", 200, "", `[{"user_id":123456}]`),
		ex("bob", "GET", "http://lab/me", 200, "", `[{"account_id":123456}]`),
		ex("bob", "POST", "http://lab/profile", 200, `{"user_id":123456}`, `{}`),
	})
	if len(entries) != 1 || entries[0].SourceIdentity != "carol" ||
		entries[0].Field != "user_id" || entries[0].Verdict != VerdictServed {
		t.Fatalf("user_id chain misattributed: %+v", entries)
	}
	// Positive controls: spelling variants of the same
	// field (camelCase, plural array), a generic id use,
	// and a field-less path use all still chain.
	for name, use := range map[string]models.Exchange{
		"camelCase": ex("bob", "POST", "http://lab/export", 200, `{"orderId":123456}`, `{}`),
		"plural":    ex("bob", "POST", "http://lab/export", 200, "order_ids[]=123456", `{}`),
		"generic":   ex("bob", "POST", "http://lab/graphql", 200, `{"id":123456}`, `{}`),
		"path":      ex("bob", "GET", "http://lab/orders/123456", 200, "", `{}`),
		"query":     ex("bob", "GET", "http://lab/orders?order_id=123456", 200, "", `{}`),
	} {
		entries = Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
			use,
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictServed {
			t.Errorf("%s use lost its chain: %+v", name, entries)
		}
	}
	// Positive control: bob's own disclosure in the same
	// namespace still suppresses the chain.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex("bob", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex("bob", "POST", "http://lab/export", 200, `{"order_id":123456}`, `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("own same-field disclosure chained: %+v", entries)
	}
}
