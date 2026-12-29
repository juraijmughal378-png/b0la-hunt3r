package permdiff

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
)

// Review 2026-12-29 second pass (lane Z): tupleKey
// compared owner/accessed-as exactly, so the same row
// respelled "ALICE" in the current snapshot counted as
// one removed + one added row — manufacturing a
// denominator-shrink regression (and hiding a matched
// state change) from a label spelling permplan itself
// treats as the same account.
func TestReview20261229bIdentityLabelFolding(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")})
	plan := testPlan()
	plan.Rows[0].Owner = "ALICE"
	plan.Rows[0].AccessedAs = "ｂｏｂ"
	cur := snapshot(t, plan, []permcoverage.Executed{cleanExec("r1")})
	d, err := Compare(base, cur, Options{FailOnRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.MatchedRows != 4 || d.Added != 0 || d.Removed != 0 || d.Regressions != 0 || d.Gate.Tripped {
		t.Fatalf("respelled identity split into added+removed: matched=%d added=%d removed=%d regressions=%d gate=%+v",
			d.MatchedRows, d.Added, d.Removed, d.Regressions, d.Gate)
	}
	// Control: a genuinely different owner is still
	// added+removed and trips the regression gate.
	plan = testPlan()
	plan.Rows[0].Owner = "carol"
	cur = snapshot(t, plan, []permcoverage.Executed{cleanExec("r1")})
	d, err = Compare(base, cur, Options{FailOnRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.Added != 1 || d.Removed != 1 || !d.Gate.Tripped {
		t.Fatalf("distinct owner folded into a match: %+v gate=%+v", d, d.Gate)
	}
}
