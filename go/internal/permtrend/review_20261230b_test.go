package permtrend

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
)

// Lane BU wave10 second pass (2026-12-30): step-kind
// bounds were checked kind by kind, so a matched
// regression (clean -> confirmed) could be relabelled
// ambiguous using the same-state rows' slack, with
// totals and gate edited to a pass. No allocation of
// kinds to rows produces that step: the changed row
// must carry regression or drift, and a same-state
// ambiguous row would be a second kind, not a
// replacement for the first.
func TestReview20261230bRegressionRelabelledAmbiguousRefused(t *testing.T) {
	tr, err := Build([]permcoverage.Report{
		snap(t, clean("r1")), snap(t, conf("r1")), snap(t, conf("r1")),
	}, Options{FailOnAnyRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	if tr.Steps[0].Regressions != 1 || tr.Steps[0].Ambiguous != 0 ||
		tr.Steps[0].Drift != 0 || !tr.Gate.Tripped {
		t.Fatalf("genuine trend: step=%+v gate=%+v", tr.Steps[0], tr.Gate)
	}
	raw, _ := json.Marshal(tr)
	if _, err := ParseTrend(raw); err != nil {
		t.Fatalf("positive control refused: %v", err)
	}

	// Relabel the regression ambiguous and pass the gate.
	mut := tr
	mut.Steps = append([]Step(nil), tr.Steps...)
	mut.Steps[0].Regressions = 0
	mut.Steps[0].Ambiguous = 1
	mut.TotalRegressions = 0
	mut.Gate.Tripped = false
	mut.Gate.Reasons = []string{}
	raw, _ = json.Marshal(mut)
	if _, err := ParseTrend(raw); err == nil {
		t.Fatal("ParseTrend accepted regression relabelled ambiguous beside a passing gate")
	}

	// Positive controls the recount must still allow:
	// the changed row drifted instead of scoring (drift
	// replaces the regression kind), and a same-state
	// row turned ambiguous beside the real regression.
	for name, edit := range map[string]func(*Trend){
		"regression row drifted": func(x *Trend) {
			x.Steps[0].Regressions = 0
			x.Steps[0].Drift = 1
			x.TotalRegressions = 0
			x.Gate.Tripped = false
			x.Gate.Reasons = []string{}
		},
		"same-state ambiguous beside regression": func(x *Trend) {
			x.Steps[0].Ambiguous = 1
		},
	} {
		cp := tr
		cp.Steps = append([]Step(nil), tr.Steps...)
		cp.Gate.Reasons = append([]string(nil), tr.Gate.Reasons...)
		edit(&cp)
		raw, _ = json.Marshal(cp)
		if _, err := ParseTrend(raw); err != nil {
			t.Errorf("%s: feasible step refused: %v", name, err)
		}
	}
}

// Cross-package alignment (lane BU wave10): permdiff
// now counts an added candidate/demoted/expected_access
// row's CONFIRMED leg in NewConfirmed; the trend recount
// bound for added rows must accept that genuine step
// (and still refuse erasing it).
func TestReview20261230bAddedCandidateNewConfirmedParses(t *testing.T) {
	planA := testPlan()
	planA.Rows = planA.Rows[:1]
	planA.Summary.Rows = 1
	planB := testPlan()
	planB.Rows = planB.Rows[:2]
	planB.Summary.Rows = 2
	a, err := permcoverage.Account(planA, []permcoverage.Executed{clean("r1")})
	if err != nil {
		t.Fatal(err)
	}
	cand := permcoverage.Executed{RowID: "r2", Verdict: "CONFIRMED", Reportable: false, Rule: "canary_marker_match"}
	b, err := permcoverage.Account(planB, []permcoverage.Executed{clean("r1"), cand})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := Build([]permcoverage.Report{a, b, b}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if tr.Steps[0].NewConfirmed != 1 || tr.TotalNewConfirmed != 1 {
		t.Fatalf("added candidate leg not counted: step=%+v total=%d", tr.Steps[0], tr.TotalNewConfirmed)
	}
	raw, _ := json.Marshal(tr)
	if _, err := ParseTrend(raw); err != nil {
		t.Fatalf("genuine trend with added candidate refused: %v", err)
	}
	// Erasing the count must still be refused.
	mut := tr
	mut.Steps = append([]Step(nil), tr.Steps...)
	mut.Steps[0].NewConfirmed = 0
	mut.TotalNewConfirmed = 0
	raw, _ = json.Marshal(mut)
	if _, err := ParseTrend(raw); err == nil {
		t.Fatal("ParseTrend accepted erased added-candidate new-confirmed count")
	}
}
