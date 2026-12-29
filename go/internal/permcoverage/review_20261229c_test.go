package permcoverage

import "testing"

// Lane AQ third pass (2026-12-29): foldLabel folded only
// case/padding/fullwidth/long-s/Kelvin, weaker than
// proofcontract.FoldIdentityLabel used by every other
// surface. A duplicate row respelled with a zero-width,
// Cyrillic-lookalike or combining spelling inflated the
// planned denominator, a self-pair in such a spelling
// passed, and an executed record naming the identity
// that way fell to unknown instead of covering its row.
func TestReview20261229cIdentityFoldMatchesProofContract(t *testing.T) {
	for _, owner := range []string{"alice\u200b", "\u0430lice", "alice\u0301", "𝐚lice"} {
		plan := testPlan()
		dup := plan.Rows[0]
		dup.ID = "r5"
		dup.Owner = owner
		plan.Rows = append(plan.Rows, dup)
		plan.Summary.Rows = len(plan.Rows)
		if _, err := Account(plan, nil); err == nil {
			t.Fatalf("duplicate row under owner spelling %q accepted", owner)
		}
	}
	plan := testPlan()
	plan.Rows[0].AccessedAs = "alice\u200b"
	if _, err := Account(plan, nil); err == nil {
		t.Fatal("zero-width self-pair accepted")
	}
	rep, err := Account(testPlan(), []Executed{
		{Method: "GET", Path: "/api/notes/{id}", Owner: "alice\u200b", AccessedAs: "\u0432ob", Verdict: "NOT_CONFIRMED"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.ExecutedRows != 1 || rep.Summary.UnknownExecs != 0 {
		t.Fatalf("folded-spelling record not matched: %+v unknown=%+v", rep.Summary, rep.Unknown)
	}
	// Control: a genuinely different identity stays unknown.
	rep, err = Account(testPlan(), []Executed{
		{Method: "GET", Path: "/api/notes/{id}", Owner: "carol", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.UnknownExecs != 1 || rep.Summary.ExecutedRows != 0 {
		t.Fatalf("distinct identity folded into a row: %+v", rep.Summary)
	}
}
