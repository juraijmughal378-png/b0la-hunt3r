package permcoverage

import "testing"

// Review 2026-12-29 (lane E): field_stripped_read is a
// non-reportable class everywhere else (oracle downgrades
// it; matrixreport/clientreport never count it as a
// finding or candidate), yet permcoverage accepted it as
// a matching read class and promoted a CONFIRMED +
// reportable record to StateConfirmed.
func TestFieldStrippedReadNeverConfirmed(t *testing.T) {
	for _, class := range []string{"field_stripped_read", "Field_Stripped_Read", " field_stripped_read "} {
		rep, err := Account(testPlan(), []Executed{
			{RowID: "r1", Verdict: "CONFIRMED", Reportable: true, Class: class, Rule: "canary_marker_match"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Summary.Confirmed != 0 || rep.Summary.Candidate != 0 || rep.Summary.Demoted != 1 {
			t.Fatalf("class %q promoted: %+v", class, rep.Summary)
		}
	}
	// One field-stripped record beside a clean object_read
	// record demotes the row: every record must stand.
	rep, err := Account(testPlan(), []Executed{
		{RowID: "r1", Verdict: "CONFIRMED", Reportable: true, Class: "object_read", Rule: "canary_marker_match"},
		{RowID: "r1", Verdict: "CONFIRMED", Reportable: true, Class: "field_stripped_read", Rule: "canary_marker_match"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Confirmed != 0 || rep.Summary.Demoted != 1 {
		t.Fatalf("mixed records promoted: %+v", rep.Summary)
	}
	// Positive control: a clean object_read still confirms.
	rep, err = Account(testPlan(), []Executed{
		{RowID: "r1", Verdict: "CONFIRMED", Reportable: true, Class: "object_read", Rule: "canary_marker_match"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Confirmed != 1 || rep.Summary.Demoted != 0 {
		t.Fatalf("positive control lost: %+v", rep.Summary)
	}
}

// A known non-confirming rule beside CONFIRMED is a
// downgrade the oracle already made; with reportable
// false it must not resurface as a candidate either
// (matrixreport effectiveCandidate excludes it).
func TestNonConfirmingRuleNeverCandidate(t *testing.T) {
	rep, err := Account(testPlan(), []Executed{
		{RowID: "r1", Verdict: "CONFIRMED", Reportable: false, Rule: "shared_baseline"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Candidate != 0 || rep.Summary.Confirmed != 0 || rep.Summary.Demoted != 1 {
		t.Fatalf("downgraded rule resurfaced: %+v", rep.Summary)
	}
	// Positive control: not-reportable with a confirming
	// rule stays a candidate.
	rep, err = Account(testPlan(), []Executed{
		{RowID: "r1", Verdict: "CONFIRMED", Reportable: false, Rule: "canary_marker_match"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Candidate != 1 || rep.Summary.Demoted != 0 {
		t.Fatalf("positive control lost: %+v", rep.Summary)
	}
}

// Relation and expectation must agree (permplan relate):
// equal/lower is expected-denied, higher is
// expected-allowed, unknown is denied-or-unknown. Without
// the cross-check a hand edit hides a confirmed finding
// as expected_access or invents one on a higher pair, and
// Account itself accepted non-canonical plan rows whose
// report its own ValidateReport then rejected.
func TestRelationExpectationCrossCheck(t *testing.T) {
	confirmed := Executed{RowID: "r1", Verdict: "CONFIRMED", Reportable: true, Rule: "canary_marker_match"}
	rep, err := Account(testPlan(), []Executed{confirmed})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateReport(rep); err != nil {
		t.Fatalf("positive control refused: %v", err)
	}
	// Hide: equal pair relabelled expected-allowed /
	// expected_access, summary adjusted to match.
	hide := rep
	hide.Rows = append([]RowResult(nil), rep.Rows...)
	hide.Rows[0].Row.Expectation = "expected_allowed_or_policy_dependent"
	hide.Rows[0].State = StateExpectedAccess
	hide.Summary.Confirmed = 0
	hide.Summary.ExpectedAccess = 1
	if err := ValidateReport(hide); err == nil {
		t.Fatal("confirmed finding hidden as expected_access accepted")
	}
	// Invent: higher pair claimed expected-denied/confirmed.
	invent := rep
	invent.Rows = append([]RowResult(nil), rep.Rows...)
	invent.Rows[0].Row.Relation = "higher_privilege_access"
	invent.Summary.ByRelation = map[string]Breakdown{
		"higher_privilege_access": {Planned: 1, Executed: 1},
		"equal_privilege":         {Planned: 2, Untested: 2},
		"lower_privilege_access":  {Planned: 1, Untested: 1},
	}
	if err := ValidateReport(invent); err == nil {
		t.Fatal("invented confirmed on higher-privilege pair accepted")
	}
	// Account refuses non-canonical plan rows outright.
	plan := testPlan()
	plan.Rows[0].Relation = "bogus"
	if _, err := Account(plan, nil); err == nil {
		t.Fatal("Account accepted bogus relation")
	}
	plan = testPlan()
	plan.Rows[0].Tier = "P9"
	if _, err := Account(plan, nil); err == nil {
		t.Fatal("Account accepted bogus tier")
	}
	plan = testPlan()
	plan.Rows[0].Method = "get"
	if _, err := Account(plan, nil); err == nil {
		t.Fatal("Account accepted non-canonical method")
	}
	plan = testPlan()
	plan.Rows[0].Priority = 99999
	if _, err := Account(plan, nil); err == nil {
		t.Fatal("Account accepted out-of-bound priority")
	}
	plan = testPlan()
	plan.Rows[0].Expectation = "expected_allowed_or_policy_dependent"
	if _, err := Account(plan, nil); err == nil {
		t.Fatal("Account accepted relation/expectation mismatch")
	}
}

// The untested list must be exactly the untested rows,
// in priority order: editing only the copy's class turned
// a DELETE skeleton check into a read check.
func TestUntestedListExactCopy(t *testing.T) {
	rep, err := Account(testPlan(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateReport(rep); err != nil {
		t.Fatalf("positive control refused: %v", err)
	}
	forged := rep
	forged.Untested = append([]RowResult(nil), rep.Untested...)
	for i := range forged.Untested {
		if forged.Untested[i].Row.Class == "delete" {
			forged.Untested[i].Row.Class = "read"
		}
	}
	if err := ValidateReport(forged); err == nil {
		t.Fatal("forged untested-list class accepted")
	}
	reordered := rep
	reordered.Untested = append([]RowResult(nil), rep.Untested...)
	reordered.Untested[0], reordered.Untested[len(reordered.Untested)-1] =
		reordered.Untested[len(reordered.Untested)-1], reordered.Untested[0]
	if err := ValidateReport(reordered); err == nil {
		t.Fatal("reordered untested list accepted")
	}
}
