package permtrend

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
)

// Lane AQ third pass (2026-12-29): foldLabel was weaker
// than proofcontract.FoldIdentityLabel, so one snapshot
// respelling an owner with a zero-width spelling split
// the row into two histories with invented churn.
func TestReview20261229cIdentityFoldMatchesProofContract(t *testing.T) {
	midPlan := testPlan()
	midPlan.Rows[0].Owner = "alice\u200b"
	midPlan.Rows[0].AccessedAs = "\u0432ob"
	mid, err := permcoverage.Account(midPlan, []permcoverage.Executed{clean("r1")})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := Build([]permcoverage.Report{
		snap(t, clean("r1")), mid, snap(t, clean("r1")),
	}, Options{FailOnFlap: true, FailOnAnyRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Histories) != 4 || tr.FlappingRows != 0 || tr.TotalRegressions != 0 || tr.Gate.Tripped {
		t.Fatalf("respelled identity split histories: histories=%d flapping=%d regressions=%d gate=%+v",
			len(tr.Histories), tr.FlappingRows, tr.TotalRegressions, tr.Gate)
	}
	for _, st := range tr.Steps {
		if st.Added != 0 || st.Removed != 0 {
			t.Fatalf("respelled identity churned a step: %+v", st)
		}
	}
}
