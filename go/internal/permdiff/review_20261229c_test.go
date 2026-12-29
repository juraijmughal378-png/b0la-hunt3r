package permdiff

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
)

// Lane AQ third pass (2026-12-29): foldLabel was weaker
// than proofcontract.FoldIdentityLabel, so respelling a
// row owner with a zero-width/Cyrillic spelling split it
// into added+removed. Separately, delta.duplicate_rows
// was never recounted or bounded by the snapshots: each
// side's duplicate-row count lies within its planned
// rows, so a delta beyond that is hand-edited.
func TestReview20261229cIdentityFoldAndDuplicateDeltaBound(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")})
	plan := testPlan()
	plan.Rows[0].Owner = "alice\u200b"
	plan.Rows[0].AccessedAs = "\u0432ob"
	cur := snapshot(t, plan, []permcoverage.Executed{cleanExec("r1")})
	d, err := Compare(base, cur, Options{FailOnRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.MatchedRows != 4 || d.Added != 0 || d.Removed != 0 || d.Gate.Tripped {
		t.Fatalf("respelled identity split: matched=%d added=%d removed=%d gate=%+v",
			d.MatchedRows, d.Added, d.Removed, d.Gate)
	}
	raw, _ := json.Marshal(d)
	if _, err := ParseDiff(raw); err != nil {
		t.Fatalf("clean diff refused: %v", err)
	}
	for _, delta := range []int{5, -5, 9999} {
		mut := d
		mut.Delta.DuplicateRows = delta
		raw, _ := json.Marshal(mut)
		if _, err := ParseDiff(raw); err == nil {
			t.Errorf("hand-edited duplicate_rows delta %d accepted (planned 4/4)", delta)
		}
	}
	// Control: an in-bound duplicate delta still parses.
	mut := d
	mut.Delta.DuplicateRows = 1
	raw, _ = json.Marshal(mut)
	if _, err := ParseDiff(raw); err != nil {
		t.Fatalf("in-bound duplicate delta refused: %v", err)
	}
}
