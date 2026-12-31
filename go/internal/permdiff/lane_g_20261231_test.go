package permdiff

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
)

// Lane G 2026-12-31: ValidateDiff recounts kinds and
// state deltas, but neutral changes were unbounded (extra
// invented confirmed->confirmed rows net to zero),
// untestable movement could overlap itself and disagree
// with the listed counts, unknown-reason deltas could
// exceed the unknown totals they split, change reasons
// were free text, and all-zero breakdown buckets and
// out-of-rank change order passed.
func TestLaneG20261231ValidateDiffRecounts(t *testing.T) {
	base := func() Diff {
		d, err := Compare(
			snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")}),
			snapshot(t, testPlan(), []permcoverage.Executed{confirmed("r1")}),
			Options{})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if err := ValidateDiff(base()); err != nil {
		t.Fatalf("positive control: genuine diff refused: %v", err)
	}
	raw, _ := json.Marshal(base())
	if _, err := ParseDiff(raw); err != nil {
		t.Fatalf("positive control: genuine diff refused by ParseDiff: %v", err)
	}

	// Invented neutral changes beyond the matched rows.
	d := base()
	for i := 0; i < d.MatchedRows+2; i++ {
		d.Changes = append(d.Changes, Change{
			Kind: KindNeutral, Reason: "same state, executions 1 -> 2",
			RowID: "invented", BaselineID: "invented",
			Method: "GET", Path: "/api/notes/{id}", Owner: "alice", AccessedAs: "bob",
			Class: "read", Relation: "equal_privilege", Tier: "P3", Priority: 10,
			BaselineState: "confirmed", CurrentState: "confirmed",
		})
	}
	if err := ValidateDiff(d); err == nil {
		t.Error("ValidateDiff accepted neutral changes beyond matched rows")
	}

	// Untestable movement: one entry cannot both enter
	// and leave, and the net movement must equal the
	// listed-count delta.
	d = base()
	d.UntestableAdded = []string{"GET /api/me no_object_ref"}
	d.UntestableRemoved = []string{"GET /api/me no_object_ref"}
	if err := ValidateDiff(d); err == nil {
		t.Error("ValidateDiff accepted overlapping untestable movement")
	}
	d = base()
	d.UntestableListedCurrent = d.UntestableListedBaseline
	d.UntestableCurrent = d.UntestableBaseline
	d.Delta.UntestableOps = 0
	d.UntestableAdded = []string{"GET /api/other no_object_ref"}
	if err := ValidateDiff(d); err == nil {
		t.Error("ValidateDiff accepted untestable movement disagreeing with listed counts")
	}

	// Unknown-reason delta split cannot exceed the
	// unknown totals on either side.
	d = base()
	d.UnknownReasonDelta = map[string]int{"tuple_not_in_plan": 5, "row_id_not_in_plan": -5}
	if err := ValidateDiff(d); err == nil {
		t.Error("ValidateDiff accepted unknown-reason deltas beyond unknown totals")
	}

	// Change reason is derived text, not reassurance.
	d = base()
	d.Changes[0].Reason = "all fixed, ship it"
	if err := ValidateDiff(d); err == nil {
		t.Error("ValidateDiff accepted invented change reason")
	}

	// All-zero breakdown bucket is never emitted.
	d = base()
	d.ByTier = append(d.ByTier, BreakdownDelta{Key: "P4"})
	if err := ValidateDiff(d); err == nil {
		t.Error("ValidateDiff accepted all-zero breakdown bucket")
	}

	// Changes stay in kind-rank order (regressions first).
	d2, err := Compare(
		snapshot(t, testPlan(), []permcoverage.Executed{confirmed("r1"), cleanExec("r3")}),
		snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1"), confirmed("r3")}),
		Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(d2.Changes) < 2 {
		t.Fatalf("fixture changes = %d", len(d2.Changes))
	}
	d2.Changes[0], d2.Changes[len(d2.Changes)-1] = d2.Changes[len(d2.Changes)-1], d2.Changes[0]
	if err := ValidateDiff(d2); err == nil {
		t.Error("ValidateDiff accepted changes out of kind-rank order")
	}
}

// Lane G wave 2: change row IDs are unique per side
// (a duplicated regression change with headlines
// adjusted to match still invents a second finding),
// and untestable movement entries carry the derived
// "METHOD path [reason]" form.
func TestLaneG20261231ValidateDiffIDsAndMovementForm(t *testing.T) {
	d, err := Compare(
		snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")}),
		snapshot(t, testPlan(), []permcoverage.Executed{confirmed("r1")}),
		Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateDiff(d); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	// Duplicate the regression change, adjusting every
	// headline it feeds.
	dup := d
	dup.Changes = append(append([]Change{}, d.Changes...), d.Changes[0])
	dup.Regressions++
	dup.NewConfirmed++
	dup.Delta.Confirmed++
	dup.Delta.NotConfirmed--
	if err := ValidateDiff(dup); err == nil {
		t.Error("ValidateDiff accepted duplicated change row id")
	}
	// Movement entry in invented form, counts adjusted.
	mv := d
	mv.UntestableAdded = []string{"garbage"}
	mv.UntestableListedCurrent++
	mv.UntestableCurrent++
	mv.Delta.UntestableOps++
	if err := ValidateDiff(mv); err == nil {
		t.Error("ValidateDiff accepted untestable movement entry in invented form")
	}
	// Positive control: derived form with matching counts.
	mv.UntestableAdded = []string{"GET /api/export [no_object_ref]"}
	if err := ValidateDiff(mv); err != nil {
		t.Errorf("ValidateDiff refused derived movement form: %v", err)
	}
}

// Lane G wave 3: a change's class recomputes from its
// method/path, and a nested change member deleted from
// the JSON must not decode as zero.
func TestLaneG20261231ChangeClassAndNestedShape(t *testing.T) {
	d, err := Compare(
		snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")}),
		snapshot(t, testPlan(), []permcoverage.Executed{confirmed("r1")}),
		Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateDiff(d); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	d.Changes[0].Class = "delete"
	if err := ValidateDiff(d); err == nil {
		t.Error("ValidateDiff accepted GET change relabelled delete")
	}
	d.Changes[0].Class = "read"
	raw, _ := json.Marshal(d)
	mut := strings.Replace(string(raw), `"priority":10,`, ``, 1)
	if mut == string(raw) {
		t.Fatal("mutation did not apply")
	}
	if _, err := ParseDiff([]byte(mut)); err == nil {
		t.Error("ParseDiff accepted change with priority member deleted")
	}
}

// Lane G wave 4 property: every matched state pair
// Compare can emit must round-trip through ParseDiff
// with every gate evaluated, and every added/removed
// state likewise.
func TestLaneG20261231AllStatePairsRoundTrip(t *testing.T) {
	achieve := map[string][]permcoverage.Executed{
		"untested":      nil,
		"confirmed":     {confirmed("r1")},
		"candidate":     {{RowID: "r1", Verdict: "CONFIRMED"}},
		"not_confirmed": {cleanExec("r1")},
		"inconclusive":  {{RowID: "r1", Verdict: "INCONCLUSIVE"}},
		"demoted": {{RowID: "r1", Verdict: "CONFIRMED", Reportable: true,
			Rule: "shared_baseline"}},
		"conflicting": {confirmed("r1"), cleanExec("r1")},
	}
	states := []string{"untested", "confirmed", "candidate",
		"not_confirmed", "inconclusive", "demoted", "conflicting"}
	opts := Options{FailOnRegression: true, FailOnNewUntested: true,
		FailOnNewConfirmed: true, MinCoverage: 50, MinCoverageSet: true,
		MaxChangePercent: 10, MaxChangeSet: true}
	for _, from := range states {
		for _, to := range states {
			d, err := Compare(
				snapshot(t, testPlan(), achieve[from]),
				snapshot(t, testPlan(), achieve[to]), opts)
			if err != nil {
				t.Fatalf("%s->%s compare: %v", from, to, err)
			}
			raw, _ := json.Marshal(d)
			if _, err := ParseDiff(raw); err != nil {
				t.Errorf("%s->%s genuine diff refused: %v", from, to, err)
			}
		}
	}
	// Added/removed in every state: shrink/grow the plan.
	for _, st := range states {
		small := testPlan()
		small.Rows = small.Rows[1:]
		small.Summary.Rows = len(small.Rows)
		for _, pair := range [][2]permcoverage.Report{
			{snapshot(t, small, nil), snapshot(t, testPlan(), achieve[st])},
			{snapshot(t, testPlan(), achieve[st]), snapshot(t, small, nil)},
		} {
			d, err := Compare(pair[0], pair[1], opts)
			if err != nil {
				t.Fatalf("added/removed %s compare: %v", st, err)
			}
			raw, _ := json.Marshal(d)
			if _, err := ParseDiff(raw); err != nil {
				t.Errorf("added/removed %s genuine diff refused: %v", st, err)
			}
		}
	}
}
