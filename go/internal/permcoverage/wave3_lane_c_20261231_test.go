package permcoverage

// Wave3 lane C adversarial (2026-12-31): a cache_leak
// executed record on a read row was class_mismatch ->
// unknown + row untested, so classify's cache_leak
// demotion was unreachable. It must account as an
// executed, demoted row (never a finding).

import "testing"

func TestWave3LaneCCacheLeakAccountsDemoted(t *testing.T) {
	rep, err := Account(testPlan(), []Executed{
		{RowID: "r1", Verdict: "CONFIRMED", Reportable: true,
			Class: "cache_leak", Rule: "cache_leak"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Rows[0].State != StateDemoted {
		t.Fatalf("cache_leak state=%s want demoted (unknown=%+v)",
			rep.Rows[0].State, rep.Unknown)
	}
	if rep.Summary.Demoted != 1 || rep.Summary.Confirmed != 0 ||
		rep.Summary.UnknownExecs != 0 || rep.Summary.ExecutedRows != 1 {
		t.Fatalf("summary=%+v", rep.Summary)
	}
	if err := ValidateReport(rep); err != nil {
		t.Fatalf("genuine report refused: %v", err)
	}
	// cache_leak on a delete row is still a mismatch.
	rep, err = Account(testPlan(), []Executed{
		{RowID: "r2", Verdict: "CONFIRMED", Reportable: true,
			Class: "cache_leak", Rule: "cache_leak"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.UnknownExecs != 1 || rep.Rows[1].State != StateUntested {
		t.Fatalf("delete-row cache_leak: summary=%+v state=%s",
			rep.Summary, rep.Rows[1].State)
	}
}

func TestWave3LaneCFunctionLevelAccounts(t *testing.T) {
	// r4 is the GET /api/admin/users read row; a BFLA
	// execution carries class function_level.
	rep, err := Account(testPlan(), []Executed{
		{RowID: "r4", Verdict: "CONFIRMED", Reportable: true,
			Class: "function_level", Rule: "function_level_confirmed"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Rows[3].State != StateConfirmed ||
		rep.Summary.UnknownExecs != 0 || rep.Summary.ExecutedRows != 1 {
		t.Fatalf("function_level accounting: state=%s summary=%+v unknown=%+v",
			rep.Rows[3].State, rep.Summary, rep.Unknown)
	}
	if err := ValidateReport(rep); err != nil {
		t.Fatalf("genuine report refused: %v", err)
	}
}
