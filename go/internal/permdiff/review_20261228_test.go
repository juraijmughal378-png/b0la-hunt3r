package permdiff

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
)

// Review 2026-12-28 (wave AH, second pass): a genuine diff
// must validate and round-trip, drift must not hide a new
// confirmed leg or a coverage loss from the work list, and
// hand-edited derivable counts must be refused.

func TestReview28ConflictingGainingConfirmedLegRoundTrips(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{
		{RowID: "r1", Verdict: "NOT_CONFIRMED"},
		{RowID: "r1", Verdict: "INCONCLUSIVE"},
	})
	cur := snapshot(t, testPlan(), []permcoverage.Executed{
		confirmed("r1"),
		{RowID: "r1", Verdict: "NOT_CONFIRMED"},
	})
	d, err := Compare(base, cur, Options{FailOnNewConfirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.NewConfirmed != 1 || !d.Gate.Tripped {
		t.Fatalf("new confirmed leg not counted: %+v gate=%+v", d, d.Gate)
	}
	if err := ValidateDiff(d); err != nil {
		t.Fatalf("genuine diff refused by ValidateDiff: %v", err)
	}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseDiff(raw); err != nil {
		t.Fatalf("genuine diff does not round-trip ParseDiff: %v", err)
	}
}

func TestReview28DriftConflictingConfirmedLegCounts(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")})
	drifted := testPlan()
	drifted.Rows[0].Priority = 11 // plan-meaning drift, same tier
	cur := snapshot(t, drifted, []permcoverage.Executed{
		confirmed("r1"),
		{RowID: "r1", Verdict: "NOT_CONFIRMED"},
	})
	d, err := Compare(base, cur, Options{FailOnNewConfirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.Drift != 1 || d.NewConfirmed != 1 || !d.Gate.Tripped {
		t.Fatalf("drift hid new confirmed leg: drift=%d newConfirmed=%d gate=%+v", d.Drift, d.NewConfirmed, d.Gate)
	}
	// Positive control: drift into a conflicting row with
	// no confirmed leg counts no new confirmed.
	cur2 := snapshot(t, drifted, []permcoverage.Executed{
		{RowID: "r1", Verdict: "INCONCLUSIVE"},
		{RowID: "r1", Verdict: "NOT_CONFIRMED"},
	})
	d2, err := Compare(base, cur2, Options{FailOnNewConfirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	if d2.NewConfirmed != 0 || d2.Gate.Tripped {
		t.Fatalf("positive control: drift without confirmed leg counted: %+v gate=%+v", d2, d2.Gate)
	}
}

func TestReview28WorkListIncludesDriftCoverageLoss(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")})
	drifted := testPlan()
	drifted.Rows[0].Priority = 11
	cur := snapshot(t, drifted, nil)
	d, err := Compare(base, cur, Options{})
	if err != nil {
		t.Fatal(err)
	}
	work := EmitWorkList(cur, d)
	found := false
	for _, check := range work.Checks {
		if check.RowID == "r1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("drift coverage loss missing from work list: %+v changes=%+v", work.Checks, d.Changes)
	}
	// Positive control: a row untested in both snapshots
	// (drift only) is not repeated on the work list.
	baseUntested := snapshot(t, testPlan(), nil)
	d2, err := Compare(baseUntested, cur, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range EmitWorkList(cur, d2).Checks {
		if check.RowID == "r1" {
			t.Fatalf("both-untested drift row repeated on work list")
		}
	}
}

func TestReview28ValidateDiffDerivableCounts(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")})
	cur := snapshot(t, testPlan(), []permcoverage.Executed{confirmed("r1"), cleanExec("r3")})
	genuine, err := Compare(base, cur, Options{FailOnRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateDiff(genuine); err != nil {
		t.Fatalf("positive control: genuine diff refused: %v", err)
	}
	tampers := map[string]func(*Diff){
		"confirmed delta":   func(d *Diff) { d.Delta.Confirmed = 99 },
		"untested delta":    func(d *Diff) { d.Delta.Untested = 99 },
		"complete changed":  func(d *Diff) { d.Delta.CompleteChanged = !d.Delta.CompleteChanged },
		"complete flag lie": func(d *Diff) { d.CurrentComplete = true },
		"breakdown sum": func(d *Diff) {
			d.ByClass = append([]BreakdownDelta{}, d.ByClass...)
			d.ByClass[0].CurrentPlanned += 5
			d.ByClass[0].CurrentUntested += 5
		},
		"listed untestable negative": func(d *Diff) { d.UntestableListedCurrent = -1 },
		"listed exceeds claim":       func(d *Diff) { d.UntestableListedCurrent = d.UntestableCurrent + 1 },
		"unknown reason delta": func(d *Diff) {
			d.UnknownReasonDelta = map[string]int{"tuple_not_in_plan": 3}
		},
		"duplicate gate": func(d *Diff) {
			d.Gate.Evaluated = append(append([]string{}, d.Gate.Evaluated...), d.Gate.Evaluated[0])
		},
		"duplicate change tuple": func(d *Diff) {
			d.Changes = append(append([]Change{}, d.Changes...), d.Changes[0])
		},
		"non-canonical change class": func(d *Diff) {
			d.Changes = append([]Change{}, d.Changes...)
			d.Changes[0].Class = "Delete"
		},
	}
	for name, tamper := range tampers {
		d := genuine
		tamper(&d)
		if err := ValidateDiff(d); err == nil {
			t.Errorf("%s: hand-edited diff accepted", name)
		}
	}
}

func TestReview28ParseDiffMissingMembersRefused(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")})
	genuine, err := Compare(base, base, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(genuine)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseDiff(raw); err != nil {
		t.Fatalf("positive control: genuine diff refused: %v", err)
	}
	for _, mutate := range []func(map[string]json.RawMessage){
		func(m map[string]json.RawMessage) { delete(m, "changes") },
		func(m map[string]json.RawMessage) { m["changes"] = json.RawMessage("null") },
		func(m map[string]json.RawMessage) { delete(m, "delta") },
		func(m map[string]json.RawMessage) { m["gate"] = json.RawMessage("{}") },
		func(m map[string]json.RawMessage) { m["Changes"] = m["changes"] },
	} {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		mutate(m)
		edited, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseDiff(edited); err == nil {
			t.Errorf("diff with missing/null/non-canonical member accepted: %s", edited)
		}
	}
}
