package graphql

// Adversarial review 2026-12-28 (second pass): an ID
// variable used only inside a directive argument is
// not an object reference — inline directive IDs are
// already skipped for exactly that reason — yet the
// variable form attributed to the enclosing/sole root
// and fabricated a cross-identity serve when both
// identities were served their own object.
// Failing-first; positive controls pin a real
// field-argument use still crosses.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestReview20261228bDirectiveOnlyIDVariableNoCross(t *testing.T) {
	vars := map[string]any{"id": "2"}
	resp := `{"data":{"me":{"id":"me"}}}`
	queries := []string{
		// Directive on the sole root itself.
		`query($id: ID!) { me @tag(id: $id) { id } }`,
		// Directive on a nested field under the sole root.
		`query($id: ID!) { me { name @tag(id: $id) id } }`,
		// Directive on an inline fragment wrapping the root.
		`query($id: ID!) { ... @tag(id: $id) { me { id } } }`,
		// Directive on a fragment spread carrying the root.
		`query($id: ID!) { ...F @tag(id: $id) } fragment F on Query { me { id } }`,
	}
	for _, q := range queries {
		e := hardeningEntry(t, Analyze([]models.Exchange{
			r26Ex("alice", r26Body(t, q, vars), resp),
			r26Ex("bob", r26Body(t, q, vars), resp),
		}), "me")
		if e.CrossIDValues != 0 || e.Verdict == VerdictCrossIDServed {
			t.Errorf("directive-only $id fabricated cross for %q: %+v", q, e)
		}
		if len(e.IDVariables) != 0 {
			t.Errorf("directive-only $id inventoried for %q: %+v", q, e)
		}
	}
	// Positive control: $id used in a field argument as
	// well as a directive still crosses.
	q := `query($id: ID!) { invoice(id: $id) @tag(id: $id) { id } }`
	resp2 := `{"data":{"invoice":{"id":"2"}}}`
	e := hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q, vars), resp2),
		r26Ex("bob", r26Body(t, q, vars), resp2),
	}), "invoice")
	if e.CrossIDValues != 1 || e.Verdict != VerdictCrossIDServed {
		t.Errorf("field-argument $id cross lost: %+v", e)
	}
	// Positive control: plain field-argument use, no
	// directive, still crosses.
	q = `query($id: ID!) { invoice(id: $id) { id } }`
	e = hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q, vars), resp2),
		r26Ex("bob", r26Body(t, q, vars), resp2),
	}), "invoice")
	if e.CrossIDValues != 1 || e.Verdict != VerdictCrossIDServed {
		t.Errorf("plain $id cross lost: %+v", e)
	}
}
