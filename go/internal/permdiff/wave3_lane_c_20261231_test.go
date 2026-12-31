package permdiff

// Wave3 lane C adversarial (2026-12-31): removing a
// candidate/demoted/conflicting row — each carrying a
// CONFIRMED leg — scored KindRemoved, not regression,
// so permtrend's regression total (which sums
// Regressions, not Removed) waved the finding out of
// the plan. Removing a confirmed row already scored
// regression; the unsettled states must not score softer.

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
)

func TestWave3LaneCRemovedConfirmedLegIsRegression(t *testing.T) {
	achieve := map[string][]permcoverage.Executed{
		"candidate":   {{RowID: "r1", Verdict: "CONFIRMED"}},
		"demoted":     {{RowID: "r1", Verdict: "CONFIRMED", Reportable: true, Rule: "shared_baseline"}},
		"conflicting": {confirmed("r1"), cleanExec("r1")},
	}
	for state, recs := range achieve {
		base := snapshot(t, testPlan(), recs)
		if base.Rows[0].State != state {
			t.Fatalf("setup: state=%s want %s", base.Rows[0].State, state)
		}
		small := testPlan()
		small.Rows = small.Rows[1:]
		small.Summary.Rows = len(small.Rows)
		cur := snapshot(t, small, nil)
		d, err := Compare(base, cur, Options{FailOnRegression: true})
		if err != nil {
			t.Fatal(err)
		}
		if d.Removed != 1 || d.Regressions != 1 || !d.Gate.Tripped {
			t.Fatalf("removed %s: removed=%d regressions=%d gate=%v changes=%+v",
				state, d.Removed, d.Regressions, d.Gate, d.Changes)
		}
		raw, _ := json.Marshal(d)
		if _, err := ParseDiff(raw); err != nil {
			t.Fatalf("removed %s genuine diff refused: %v", state, err)
		}
	}
	// Removed clean/untested rows stay KindRemoved.
	for _, recs := range [][]permcoverage.Executed{
		{cleanExec("r1")}, nil,
	} {
		base := snapshot(t, testPlan(), recs)
		small := testPlan()
		small.Rows = small.Rows[1:]
		small.Summary.Rows = len(small.Rows)
		d, err := Compare(base, snapshot(t, small, nil), Options{})
		if err != nil || d.Regressions != 0 || d.Removed != 1 {
			t.Fatalf("removed clean/untested: err=%v regressions=%d removed=%d",
				err, d.Regressions, d.Removed)
		}
		raw, _ := json.Marshal(d)
		if _, err := ParseDiff(raw); err != nil {
			t.Fatalf("removed clean genuine diff refused: %v", err)
		}
	}
}
