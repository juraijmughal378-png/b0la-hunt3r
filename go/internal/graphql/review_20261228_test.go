package graphql

// Adversarial review 2026-12-28: directive-skipped
// sibling lending its $id to the sole remaining root,
// and explicit-null Boolean variable overriding its
// default for @include/@skip. Failing-first; positive
// controls pin real cross-serves still signal.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// query { invoice(id:$id) @skip(if:true) me } — invoice
// never executes; me is the sole kept root, so the
// sole-root shortcut attributed $id to me and two
// identities served their own me fabricated a cross.
func TestReview20261228SkippedSiblingVariableNoCross(t *testing.T) {
	q := `query($id: ID!) { invoice(id: $id) @skip(if: true) { id } me { id } }`
	vars := map[string]any{"id": "2"}
	resp := `{"data":{"me":{"id":"me"}}}`
	e := hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q, vars), resp),
		r26Ex("bob", r26Body(t, q, vars), resp),
	}), "me")
	if e.CrossIDValues != 0 || e.Verdict == VerdictCrossIDServed {
		t.Errorf("skipped sibling $id fabricated cross on me: %+v", e)
	}
	if len(e.IDVariables) != 0 {
		t.Errorf("skipped sibling $id inventoried on me: %+v", e)
	}
	// Inline-fragment variant: same shape.
	q2 := `query($id: ID!) { ... @skip(if: true) { invoice(id: $id) { id } } me { id } }`
	e = hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q2, vars), resp),
		r26Ex("bob", r26Body(t, q2, vars), resp),
	}), "me")
	if e.CrossIDValues != 0 || e.Verdict == VerdictCrossIDServed {
		t.Errorf("skipped inline-fragment $id fabricated cross: %+v", e)
	}
	// Positive control: $id used by the kept root too
	// (and by a skipped sibling) still crosses.
	q3 := `query($id: ID!) { invoice(id: $id) @skip(if: true) { id } document(id: $id) { id } }`
	resp3 := `{"data":{"document":{"id":"2"}}}`
	e = hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q3, vars), resp3),
		r26Ex("bob", r26Body(t, q3, vars), resp3),
	}), "document")
	if e.CrossIDValues != 1 || e.Verdict != VerdictCrossIDServed {
		t.Errorf("kept-root $id cross lost: %+v", e)
	}
	// Nested variant: $id used only inside a skipped
	// nested field under the sole root.
	qn := `query($id: ID!) { me { invoice(id: $id) @skip(if: true) { id } name } }`
	respn := `{"data":{"me":{"name":"x"}}}`
	e = hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, qn, vars), respn),
		r26Ex("bob", r26Body(t, qn, vars), respn),
	}), "me")
	if e.CrossIDValues != 0 || e.Verdict == VerdictCrossIDServed {
		t.Errorf("nested skipped $id fabricated cross: %+v", e)
	}
	// Nested inline ID in a skipped field likewise.
	qi := `query { me { invoice(id: "2") @skip(if: true) { id } name } }`
	e = hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, qi, nil), respn),
		r26Ex("bob", r26Body(t, qi, nil), respn),
	}), "me")
	if e.CrossIDValues != 0 || e.Verdict == VerdictCrossIDServed {
		t.Errorf("nested skipped inline id fabricated cross: %+v", e)
	}
	// Positive control: nested inline ID that executes
	// still crosses under its root.
	qi2 := `query { me { invoice(id: "2") { id } name } }`
	respi2 := `{"data":{"me":{"invoice":{"id":"2"},"name":"x"}}}`
	e = hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, qi2, nil), respi2),
		r26Ex("bob", r26Body(t, qi2, nil), respi2),
	}), "me")
	if e.CrossIDValues != 1 {
		t.Errorf("nested executed inline id cross lost: %+v", e)
	}
	// Positive control: sole root, no skip, still crosses
	// even though rootVars attribution is the only path.
	q4 := `query($id: ID!) { invoice(id: $id) { id } }`
	resp4 := `{"data":{"invoice":{"id":"2"}}}`
	e = hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q4, vars), resp4),
		r26Ex("bob", r26Body(t, q4, vars), resp4),
	}), "invoice")
	if e.CrossIDValues != 1 {
		t.Errorf("sole-root cross lost: %+v", e)
	}
}

// An explicitly-null Boolean variable overrides its
// default (GraphQL: default applies only when the
// variable is not provided). @include(if:$show) with
// $show: Boolean = true and variables {"show":null}
// is a coercion error — the field does not execute —
// but the default won and the root was judged served.
func TestReview20261228ExplicitNullBoolOverridesDefault(t *testing.T) {
	q := `query($show: Boolean = true) { invoice(id: "2") @include(if: $show) { id } }`
	resp := `{"data":{"invoice":{"id":"2"}}}`
	entries := Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q, map[string]any{"show": nil}), resp),
		r26Ex("bob", r26Body(t, q, map[string]any{"show": nil}), resp),
	})
	for _, e := range entries {
		if e.RootField == "invoice" && (e.Served != 0 || e.CrossIDValues != 0) {
			t.Errorf("explicit-null @include judged served: %+v", e)
		}
	}
	// Non-boolean supplied value is likewise a coercion
	// error, not the default.
	entries = Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q, map[string]any{"show": "yes"}), resp),
		r26Ex("bob", r26Body(t, q, map[string]any{"show": "yes"}), resp),
	})
	for _, e := range entries {
		if e.RootField == "invoice" && (e.Served != 0 || e.CrossIDValues != 0) {
			t.Errorf("string @include judged served: %+v", e)
		}
	}
	// Positive controls: omitted variable uses default
	// true (executes, crosses); explicit true executes.
	e := hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q, nil), resp),
		r26Ex("bob", r26Body(t, q, nil), resp),
	}), "invoice")
	if e.CrossIDValues != 1 {
		t.Errorf("default-true @include cross lost: %+v", e)
	}
	e = hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q, map[string]any{"show": true}), resp),
		r26Ex("bob", r26Body(t, q, map[string]any{"show": true}), resp),
	}), "invoice")
	if e.CrossIDValues != 1 {
		t.Errorf("explicit-true @include cross lost: %+v", e)
	}
}
