package permdiff

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permplan"
)

// Lane BU wave10 second pass (2026-12-30): an added row
// whose state carries a CONFIRMED verdict without being
// state=confirmed (candidate, demoted, expected_access)
// counted no new confirmed leg, so shipping new surface
// with a recorded CONFIRMED verdict passed both
// fail-on-new-confirmed and fail-on-regression — while
// the same leg gained on a matched row
// (not_confirmed -> candidate, review 2026-12-30) and an
// added confirmed/conflicting row both count. Coverage
// even rises in these fixtures, so no other gate
// sub-reason masks the bypass.
func TestReview20261230bAddedConfirmedLegCounts(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")})
	row := permplan.Row{
		ID: "r5", Method: "GET", Path: "/api/invoices/{id}", Owner: "alice",
		AccessedAs: "bob", Relation: "equal_privilege",
		Expectation: "expected_denied", Class: "read", Tier: "P2", Priority: 60,
	}
	expectedRow := row
	expectedRow.Relation = "higher_privilege_access"
	expectedRow.Expectation = "expected_allowed_or_policy_dependent"
	cases := []struct {
		name  string
		row   permplan.Row
		exec  permcoverage.Executed
		state string
	}{
		{"added candidate", row,
			permcoverage.Executed{RowID: "r5", Verdict: "CONFIRMED"},
			permcoverage.StateCandidate},
		{"added demoted", row,
			permcoverage.Executed{RowID: "r5", Verdict: "CONFIRMED", Reportable: true, Class: "field_stripped_read"},
			permcoverage.StateDemoted},
		{"added expected_access", expectedRow, confirmed("r5"),
			permcoverage.StateExpectedAccess},
	}
	for _, tc := range cases {
		plan := testPlan()
		plan.Rows = append(plan.Rows, tc.row)
		plan.Summary.Rows = len(plan.Rows)
		cur := snapshot(t, plan, []permcoverage.Executed{cleanExec("r1"), tc.exec})
		d, err := Compare(base, cur, Options{FailOnRegression: true, FailOnNewConfirmed: true})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if d.Added != 1 || len(d.Changes) != 1 || d.Changes[0].CurrentState != tc.state {
			t.Fatalf("%s: fixture did not land in %s: %+v", tc.name, tc.state, d.Changes)
		}
		if d.NewConfirmed != 1 || !d.Gate.Tripped {
			t.Errorf("%s: new confirmed leg on added row waved through: newConfirmed=%d gate=%+v",
				tc.name, d.NewConfirmed, d.Gate)
			continue
		}
		raw, _ := json.Marshal(d)
		if _, err := ParseDiff(raw); err != nil {
			t.Errorf("%s: genuine diff refused by ParseDiff: %v", tc.name, err)
		}
		// Erasing the count (and the gate trip it caused)
		// must be refused by the recount, not waved through.
		mut := d
		mut.NewConfirmed = 0
		mut.Gate.Tripped = false
		mut.Gate.Reasons = []string{}
		raw, _ = json.Marshal(mut)
		if _, err := ParseDiff(raw); err == nil {
			t.Errorf("%s: hand-edited new_confirmed=0 accepted", tc.name)
		}
	}
	// Positive control: an added row with no CONFIRMED
	// leg counts nothing and passes both gates.
	plan := testPlan()
	plan.Rows = append(plan.Rows, row)
	plan.Summary.Rows = len(plan.Rows)
	cur := snapshot(t, plan, []permcoverage.Executed{
		cleanExec("r1"),
		{RowID: "r5", Verdict: "INCONCLUSIVE"},
	})
	d, err := Compare(base, cur, Options{FailOnRegression: true, FailOnNewConfirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.NewConfirmed != 0 || d.Gate.Tripped {
		t.Fatalf("positive control: added inconclusive counted/tripped: newConfirmed=%d gate=%+v",
			d.NewConfirmed, d.Gate)
	}
	raw, _ := json.Marshal(d)
	if _, err := ParseDiff(raw); err != nil {
		t.Fatalf("positive control refused by ParseDiff: %v", err)
	}
}
