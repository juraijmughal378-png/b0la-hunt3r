package permcoverage

import (
	"encoding/json"
	"testing"
)

// Review 2026-12-30 lane BU wave10 second pass: the
// ValidateReport untested-list recount checked only the
// list length, exact-copy equality with some row, unique
// IDs and priority order — never that the copied row is
// actually untested. Substituting an exact copy of an
// executed row for a genuinely untested row (same length,
// still priority-ordered) passed the gate, so the true
// untested row vanished from the untested list and from
// EmitUntestedPlan while an already-executed row took
// its skeleton slot.
func TestReview20261230bUntestedListMustNameUntestedRows(t *testing.T) {
	rep, err := Account(testPlan(), []Executed{
		{RowID: "r1", Verdict: "NOT_CONFIRMED"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Positive control: the genuine report (untested
	// r2/r4/r3 in priority order) passes the gate and
	// its skeleton names exactly those rows.
	if err := ValidateReport(rep); err != nil {
		t.Fatalf("positive control refused: %v", err)
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("positive control ParseReport refused: %v", err)
	}
	plan := EmitUntestedPlan(rep)
	if len(plan.Checks) != 3 || plan.Checks[2].RowID != "r3" {
		t.Fatalf("positive control skeleton: %+v", plan.Checks)
	}

	// Forge: swap the last untested entry (r3, priority
	// 50) for an exact copy of the executed r1 row
	// (priority 10). Length, uniqueness, exact-copy and
	// priority order all still hold.
	forged := rep
	forged.Untested = append([]RowResult(nil), rep.Untested...)
	forged.Untested[2] = rep.Rows[0] // r1, not_confirmed
	if forged.Untested[2].State == StateUntested {
		t.Fatal("test setup: substituted row must be executed")
	}
	if err := ValidateReport(forged); err == nil {
		t.Fatal("untested list naming an executed row and omitting r3 passed ValidateReport")
	}
	raw, err = json.Marshal(forged)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseReport(raw); err == nil {
		t.Fatal("untested list naming an executed row and omitting r3 passed ParseReport")
	}
}
