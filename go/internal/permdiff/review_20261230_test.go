package permdiff

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
)

// Lane G (2026-12-30): ValidateDiff's new_confirmed
// recount disagreed with Compare's carriesConfirmed
// arithmetic. A candidate row already carries a
// CONFIRMED verdict, so candidate -> confirmed gains
// no new confirmed leg, while not_confirmed ->
// candidate gains one. Genuine diffs of both shapes
// were refused by ParseDiff.
func TestReview20261230NewConfirmedRecountMatchesCompare(t *testing.T) {
	candidate := permcoverage.Executed{RowID: "r1", Verdict: "CONFIRMED"} // not reportable: candidate
	cases := []struct {
		name string
		base []permcoverage.Executed
		cur  []permcoverage.Executed
		want int
	}{
		{"candidate to confirmed", []permcoverage.Executed{candidate}, []permcoverage.Executed{confirmed("r1")}, 0},
		{"clean to candidate", []permcoverage.Executed{cleanExec("r1")}, []permcoverage.Executed{candidate}, 1},
		{"clean to confirmed", []permcoverage.Executed{cleanExec("r1")}, []permcoverage.Executed{confirmed("r1")}, 1},
	}
	for _, tc := range cases {
		d, err := Compare(snapshot(t, testPlan(), tc.base), snapshot(t, testPlan(), tc.cur), Options{})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if d.NewConfirmed != tc.want {
			t.Fatalf("%s: NewConfirmed=%d want %d", tc.name, d.NewConfirmed, tc.want)
		}
		raw, _ := json.Marshal(d)
		if _, err := ParseDiff(raw); err != nil {
			t.Errorf("%s: genuine diff refused by ParseDiff: %v", tc.name, err)
		}
		// Hand-editing the count either way must refuse.
		for _, delta := range []int{-1, 1} {
			mut := d
			mut.NewConfirmed += delta
			if mut.NewConfirmed < 0 {
				continue
			}
			raw, _ := json.Marshal(mut)
			if _, err := ParseDiff(raw); err == nil {
				t.Errorf("%s: hand-edited new_confirmed=%d accepted", tc.name, mut.NewConfirmed)
			}
		}
	}
}

// Lane G (2026-12-30): shape hardening covered only
// the top level, delta and gate, so a lone
// case-variant key inside a change/breakdown
// ("Row_ID", "Key") still filled the field through
// Go's case-insensitive matching.
func TestReview20261230NestedCaseVariantKeys(t *testing.T) {
	d, err := Compare(
		snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")}),
		snapshot(t, testPlan(), []permcoverage.Executed{confirmed("r1")}),
		Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(d)
	if _, err := ParseDiff(raw); err != nil {
		t.Fatalf("clean diff refused: %v", err)
	}
	for _, mut := range []string{
		strings.Replace(string(raw), `"row_id":`, `"Row_ID":`, 1),
		strings.Replace(string(raw), `"key":`, `"Key":`, 1),
		strings.Replace(string(raw), `"baseline_state":`, `"baseline_ſtate":`, 1),
	} {
		if mut == string(raw) {
			t.Fatal("mutation did not apply")
		}
		if _, err := ParseDiff([]byte(mut)); err == nil {
			t.Errorf("ParseDiff accepted nested case-variant key: %.90s", mut)
		}
	}
}

// Lane G (2026-12-30): EmitWorkList matched rows by
// scrubbed tuple only, so a row untested in both
// snapshots was repeated when its path scrubbed to
// the same tuple as a newly added untested row
// (query strings are scrubbed from paths).
func TestReview20261230WorkListScrubCollision(t *testing.T) {
	basePlan := testPlan()
	basePlan.Rows = basePlan.Rows[:1]
	basePlan.Rows[0].Path = "/api/notes/{id}?view=full"
	basePlan.Summary.Rows = 1
	curPlan := testPlan()
	curPlan.Rows = curPlan.Rows[:2]
	curPlan.Rows[0].Path = "/api/notes/{id}?view=full"
	curPlan.Rows[1] = curPlan.Rows[0]
	curPlan.Rows[1].ID = "r1b"
	curPlan.Rows[1].Path = "/api/notes/{id}?view=summary"
	curPlan.Summary.Rows = 2
	base := snapshot(t, basePlan, nil)
	cur := snapshot(t, curPlan, nil)
	d, err := Compare(base, cur, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if d.AddedUntested != 1 {
		t.Fatalf("added untested = %d changes %+v", d.AddedUntested, d.Changes)
	}
	plan := EmitWorkList(cur, d)
	if len(plan.Checks) != 1 || plan.Checks[0].RowID != "r1b" {
		t.Fatalf("worklist repeated scrub-colliding row: %+v", plan.Checks)
	}
}

// Lane G (2026-12-30): gate reasons were only
// secret/control-checked, so an invented reassuring
// reason beside a tripped gate, or a reason citing
// counts the diff does not carry, parsed clean —
// unlike permtrend/telemetrybola canonical reasons.
func TestReview20261230GateReasonsCanonical(t *testing.T) {
	d, err := Compare(
		snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")}),
		snapshot(t, testPlan(), []permcoverage.Executed{confirmed("r1")}),
		Options{FailOnRegression: true, FailOnNewConfirmed: true,
			MinCoverageSet: true, MinCoverage: 99.99,
			MaxChangeSet: true, MaxChangePercent: 0.01})
	if err != nil {
		t.Fatal(err)
	}
	if !d.Gate.Tripped || len(d.Gate.Reasons) != 4 {
		t.Fatalf("gate = %+v", d.Gate)
	}
	raw, _ := json.Marshal(d)
	if _, err := ParseDiff(raw); err != nil {
		t.Fatalf("clean gated diff refused: %v", err)
	}
	for _, mut := range []func(*Diff){
		func(m *Diff) { m.Gate.Reasons[0] = "fail-on-regression: all fixed, ship it" },
		func(m *Diff) { m.Gate.Reasons = append(m.Gate.Reasons[:1], m.Gate.Reasons[2:]...) },
		func(m *Diff) { m.Gate.Reasons[1] = "fail-on-new-confirmed: 9 new confirmed row(s)" },
		func(m *Diff) { m.Gate.Evaluated[0], m.Gate.Evaluated[1] = m.Gate.Evaluated[1], m.Gate.Evaluated[0] },
	} {
		m := d
		m.Gate.Evaluated = append([]string(nil), d.Gate.Evaluated...)
		m.Gate.Reasons = append([]string(nil), d.Gate.Reasons...)
		mut(&m)
		raw, _ := json.Marshal(m)
		if _, err := ParseDiff(raw); err == nil {
			t.Errorf("ParseDiff accepted hand-edited gate %+v", m.Gate)
		}
	}
}
