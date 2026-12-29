package permcoverage

import "testing"

// Review 2026-12-29 second pass (lane Z): permplan
// treats case-variant identity labels as the same
// account ("Alice"/"alice" duplicate), yet tupleKey
// compared owner/accessed-as exactly. A hand-edited
// plan could duplicate a row under "ALICE" (or the
// fullwidth spelling) and inflate the planned
// denominator, and an executed record naming the same
// identity in another case fell to unknown instead of
// covering its row.
func TestReview20261229bIdentityLabelFolding(t *testing.T) {
	for _, owner := range []string{"ALICE", " Alice ", "ａｌｉｃｅ"} {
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
	// Self-pair in a folded spelling is still a self-pair.
	plan := testPlan()
	plan.Rows[0].AccessedAs = "ＡＬＩＣＥ"
	if _, err := Account(plan, nil); err == nil {
		t.Fatal("fullwidth self-pair accepted")
	}
	// Executed records naming the identity in another
	// case cover the row, by tuple and by row_id alike.
	rep, err := Account(testPlan(), []Executed{
		{Method: "GET", Path: "/api/notes/{id}", Owner: "ALICE", AccessedAs: "Bob", Verdict: "NOT_CONFIRMED"},
		{RowID: "r2", Owner: "Alice", AccessedAs: "BOB", Verdict: "NOT_CONFIRMED"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.ExecutedRows != 2 || rep.Summary.UnknownExecs != 0 {
		t.Fatalf("case-variant identity records not matched: %+v unknown=%+v", rep.Summary, rep.Unknown)
	}
	// Controls: a genuinely different identity stays
	// unknown, and distinct-owner rows still plan.
	rep, err = Account(testPlan(), []Executed{
		{Method: "GET", Path: "/api/notes/{id}", Owner: "carol", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.UnknownExecs != 1 || rep.Summary.ExecutedRows != 0 {
		t.Fatalf("distinct identity folded into a row: %+v", rep.Summary)
	}
	plan = testPlan()
	extra := plan.Rows[0]
	extra.ID = "r5"
	extra.Owner = "carol"
	plan.Rows = append(plan.Rows, extra)
	plan.Summary.Rows = len(plan.Rows)
	if _, err := Account(plan, nil); err != nil {
		t.Fatalf("distinct-owner row refused: %v", err)
	}
}
