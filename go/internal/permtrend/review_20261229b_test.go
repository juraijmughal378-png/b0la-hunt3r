package permtrend

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
)

// Review 2026-12-29 second pass (lane Z): history keys
// compared owner/accessed-as exactly, so one snapshot
// respelling "alice" as "ALICE" split a row into two
// histories (absent/added churn, flap and step counts
// invented from a label spelling permplan treats as
// the same account).
func TestReview20261229bIdentityLabelFolding(t *testing.T) {
	midPlan := testPlan()
	midPlan.Rows[0].Owner = "ALICE"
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
	// Control: a genuinely different owner in the middle
	// snapshot is still added+removed churn.
	midPlan = testPlan()
	midPlan.Rows[0].Owner = "carol"
	mid, err = permcoverage.Account(midPlan, []permcoverage.Executed{clean("r1")})
	if err != nil {
		t.Fatal(err)
	}
	tr, err = Build([]permcoverage.Report{
		snap(t, clean("r1")), mid, snap(t, clean("r1")),
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Histories) != 5 || tr.Steps[0].Added != 1 || tr.Steps[0].Removed != 1 {
		t.Fatalf("distinct owner folded into one history: histories=%d step=%+v", len(tr.Histories), tr.Steps[0])
	}
}
