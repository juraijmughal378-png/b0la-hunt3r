package permdiff

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permplan"
)

// CLI 201 (2026-12-27): baseline-vs-current coverage diff.
// Snapshots are built through permcoverage.Account so
// fixtures always pass ValidateReport; hand-edited
// variants are refused before diffing.

func testPlan() permplan.Plan {
	rows := []permplan.Row{
		{ID: "r1", Method: "GET", Path: "/api/notes/{id}", Owner: "alice", AccessedAs: "bob", Relation: "equal_privilege", Expectation: "expected_denied", Class: "read", Tier: "P3", Priority: 10},
		{ID: "r2", Method: "DELETE", Path: "/api/notes/{id}", Owner: "alice", AccessedAs: "bob", Relation: "equal_privilege", Expectation: "expected_denied", Class: "delete", Tier: "P1", Priority: 90},
		{ID: "r3", Method: "PUT", Path: "/api/notes/{id}", Owner: "bob", AccessedAs: "alice", Relation: "equal_privilege", Expectation: "expected_denied", Class: "write", Tier: "P2", Priority: 50},
		{ID: "r4", Method: "GET", Path: "/api/admin/users", Owner: "admin", AccessedAs: "bob", Relation: "lower_privilege_access", Expectation: "expected_denied", Class: "read", Tier: "P1", Priority: 80},
	}
	return permplan.Plan{
		Rows:       rows,
		Untestable: []permplan.Untestable{{Method: "GET", Path: "/api/me", Reason: "no_object_ref", Detail: "session-scoped"}},
		Summary:    permplan.Summary{Rows: len(rows)},
	}
}

func snapshot(t *testing.T, plan permplan.Plan, recs []permcoverage.Executed) permcoverage.Report {
	t.Helper()
	rep, err := permcoverage.Account(plan, recs)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func confirmed(id string) permcoverage.Executed {
	return permcoverage.Executed{RowID: id, Verdict: "CONFIRMED", Reportable: true, Rule: "canary_marker_match"}
}
func cleanExec(id string) permcoverage.Executed {
	return permcoverage.Executed{RowID: id, Verdict: "NOT_CONFIRMED"}
}

func TestIdenticalSnapshotsNoChange(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")})
	d, err := Compare(base, base, Options{FailOnRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Changes) != 0 || d.Regressions != 0 || d.Delta.CoveragePercent != 0 {
		t.Fatalf("identical diff = %+v", d)
	}
	if d.Gate.Tripped {
		t.Fatalf("gate tripped on identical: %+v", d.Gate)
	}
}

func TestNewConfirmedIsRegressionEvenWhenNetZero(t *testing.T) {
	// r1 confirmed->clean and r3 untested->confirmed:
	// confirmed count is unchanged, but the diff must
	// still report a regression. No netting.
	base := snapshot(t, testPlan(), []permcoverage.Executed{confirmed("r1")})
	cur := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1"), confirmed("r3")})
	d, err := Compare(base, cur, Options{FailOnRegression: true, FailOnNewConfirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.Delta.Confirmed != 0 || d.NewConfirmed != 1 || d.Regressions != 1 || d.Improvements != 1 {
		t.Fatalf("netted diff: %+v changes=%+v", d, d.Changes)
	}
	if !d.Gate.Tripped {
		t.Fatalf("gate did not trip: %+v", d.Gate)
	}
}

func TestConfirmedToUntestedIsNotAFix(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{confirmed("r1")})
	cur := snapshot(t, testPlan(), nil)
	d, err := Compare(base, cur, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if d.Regressions != 1 || d.Improvements != 0 {
		t.Fatalf("confirmed->untested scored wrong: %+v", d.Changes)
	}
	if !strings.Contains(d.Changes[0].Reason, "not fixed") {
		t.Fatalf("reason = %q", d.Changes[0].Reason)
	}
}

func TestCoverageLossAndGain(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1"), cleanExec("r2")})
	cur := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1"), cleanExec("r3")})
	d, err := Compare(base, cur, Options{FailOnRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	// Coverage percent is flat (2/4 both) but r2 lost
	// coverage: percent-only gating would miss it.
	if d.Delta.CoveragePercent != 0 || d.Regressions != 1 || d.Improvements != 1 || !d.Gate.Tripped {
		t.Fatalf("flat-percent coverage loss missed: %+v", d)
	}
}

func TestTransitionTable(t *testing.T) {
	states := []string{
		permcoverage.StateUntested, permcoverage.StateConfirmed,
		permcoverage.StateCandidate, permcoverage.StateNotConfirmed,
		permcoverage.StateInconclusive, permcoverage.StateDemoted,
		permcoverage.StateConflicting, permcoverage.StateExpectedAccess,
	}
	for _, from := range states {
		for _, to := range states {
			if from == to {
				continue
			}
			kind, reason := classifyTransition(from, to)
			if kind == "" || reason == "" {
				t.Errorf("%s->%s unclassified", from, to)
			}
			if to == permcoverage.StateConfirmed && kind != KindRegression {
				t.Errorf("%s->confirmed = %s, want regression", from, kind)
			}
			if to == permcoverage.StateUntested && kind != KindRegression {
				t.Errorf("%s->untested = %s, want regression", from, kind)
			}
			if from == permcoverage.StateConfirmed && to != permcoverage.StateNotConfirmed &&
				kind == KindImprovement {
				t.Errorf("confirmed->%s = improvement, must never read as resolved", to)
			}
		}
	}
}

func TestAddedRemovedAndDenominatorShrink(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1"), cleanExec("r2"), cleanExec("r3"), cleanExec("r4")})
	small := testPlan()
	small.Rows = small.Rows[:1]
	small.Summary.Rows = 1
	cur := snapshot(t, small, []permcoverage.Executed{cleanExec("r1")})
	d, err := Compare(base, cur, Options{FailOnRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	// 100% -> 100% by shrinking the denominator: removed
	// rows must surface and the gate must trip on the
	// untested/removed story, not wave it through.
	if d.Removed != 3 || d.Delta.Planned != -3 {
		t.Fatalf("removed = %+v", d)
	}
	// Added untested row trips its own gate.
	bigger := testPlan()
	bigger.Rows = append(bigger.Rows, permplan.Row{
		ID: "r5", Method: "GET", Path: "/api/invoices/{id}", Owner: "alice",
		AccessedAs: "bob", Relation: "equal_privilege",
		Expectation: "expected_denied", Class: "read", Tier: "P2", Priority: 60,
	})
	bigger.Summary.Rows = len(bigger.Rows)
	cur2 := snapshot(t, bigger, []permcoverage.Executed{cleanExec("r1")})
	base2 := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")})
	d2, err := Compare(base2, cur2, Options{FailOnNewUntested: true})
	if err != nil {
		t.Fatal(err)
	}
	if d2.Added != 1 || d2.AddedUntested != 1 || !d2.Gate.Tripped {
		t.Fatalf("added untested = %+v gate=%+v", d2, d2.Gate)
	}
}

func TestRemovedConfirmedIsRegression(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{confirmed("r1")})
	small := testPlan()
	small.Rows = small.Rows[1:]
	small.Summary.Rows = len(small.Rows)
	cur := snapshot(t, small, nil)
	d, err := Compare(base, cur, Options{FailOnRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.Regressions != 1 || !d.Gate.Tripped {
		t.Fatalf("removed confirmed not regression: %+v", d.Changes)
	}
}

func TestPlanDriftIsIncomparable(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{confirmed("r1")})
	drifted := testPlan()
	drifted.Rows[0].Expectation = "expected_allowed_or_policy_dependent"
	drifted.Rows[0].Relation = "higher_privilege_access"
	cur := snapshot(t, drifted, []permcoverage.Executed{confirmed("r1")})
	d, err := Compare(base, cur, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if d.Drift != 1 || d.Regressions != 0 || d.Improvements != 0 {
		t.Fatalf("drift scored: %+v", d.Changes)
	}
	if len(d.Changes[0].DriftFields) == 0 {
		t.Fatalf("drift fields empty: %+v", d.Changes[0])
	}
}

func TestTupleIdentityNotRowID(t *testing.T) {
	// Same tuple, forged/changed ID: drift, never a
	// silent merge and never added+removed.
	base := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")})
	renamed := testPlan()
	renamed.Rows[0].ID = "r1-renamed"
	cur := snapshot(t, renamed, []permcoverage.Executed{cleanExec("r1-renamed")})
	d, err := Compare(base, cur, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if d.MatchedRows != 4 || d.Added != 0 || d.Removed != 0 || d.Drift != 1 {
		t.Fatalf("tuple identity: %+v", d)
	}
}

func TestHandEditedReportsRefused(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{confirmed("r1")})
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	edits := map[string]string{
		"confirmed hidden": strings.Replace(string(raw), `"confirmed":1`, `"confirmed":0`, 1),
		"percent faked":    strings.Replace(string(raw), `"coverage_percent":25`, `"coverage_percent":100`, 1),
		"complete faked":   strings.Replace(string(raw), `"complete":false`, `"complete":true`, 1),
		"untested trimmed": strings.Replace(string(raw), `"untested":3`, `"untested":0`, 1),
		"notice forged":    strings.Replace(string(raw), "operator-supplied", "verified", 1),
		"rows null":        strings.Replace(string(raw), `"rows":[`, `"rows":null,"x":[`, 1),
		"credential field": strings.Replace(string(raw), `"notice":`, `"token":"abc","notice":`, 1),
		"duplicate key":    strings.Replace(string(raw), `"notice":`, `"notice":"x","notice":`, 1),
		"case-variant key": strings.Replace(string(raw), `"summary":`, `"Summary":`, 1),
	}
	for name, edited := range edits {
		if edited == string(raw) {
			t.Fatalf("%s: edit did not apply", name)
		}
		if _, err := permcoverage.ParseReport([]byte(edited)); err == nil {
			t.Errorf("%s: hand-edited report accepted", name)
		}
	}
	// And Compare refuses a mutated struct in either seat.
	mut := base
	mut.Summary.Confirmed = 0
	if _, err := Compare(mut, base, Options{}); err == nil {
		t.Error("mutated baseline accepted by Compare")
	}
	if _, err := Compare(base, mut, Options{}); err == nil {
		t.Error("mutated current accepted by Compare")
	}
}

func TestGateOptions(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")})
	cur := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1"), cleanExec("r2")})
	// Informational: no gate evaluated.
	d, err := Compare(base, cur, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Gate.Evaluated) != 0 || d.Gate.Tripped {
		t.Fatalf("informational gate = %+v", d.Gate)
	}
	// Min coverage floor: current is 50%.
	d, err = Compare(base, cur, Options{MinCoverage: 80, MinCoverageSet: true})
	if err != nil {
		t.Fatal(err)
	}
	if !d.Gate.Tripped {
		t.Fatalf("min-coverage did not trip: %+v", d.Gate)
	}
	d, err = Compare(base, cur, Options{MinCoverage: 50, MinCoverageSet: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.Gate.Tripped {
		t.Fatalf("min-coverage tripped at floor: %+v", d.Gate)
	}
	if _, err := Compare(base, cur, Options{MinCoverage: 101, MinCoverageSet: true}); err == nil {
		t.Error("min-coverage >100 accepted")
	}
}

func TestUnknownAndUntestableGrowthTripsRegressionGate(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")})
	cur := snapshot(t, testPlan(), []permcoverage.Executed{
		cleanExec("r1"),
		{RowID: "nope", Verdict: "NOT_CONFIRMED"},
	})
	d, err := Compare(base, cur, Options{FailOnRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.Delta.UnknownExecs != 1 || !d.Gate.Tripped {
		t.Fatalf("unknown growth: %+v gate=%+v", d.Delta, d.Gate)
	}
}

func TestEmptyVsEmptyNotAPass(t *testing.T) {
	empty := permplan.Plan{Rows: []permplan.Row{}, Summary: permplan.Summary{Rows: 0}}
	base := snapshot(t, empty, nil)
	d, err := Compare(base, base, Options{FailOnRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.CurrentComplete || !d.Gate.Tripped {
		t.Fatalf("empty-vs-empty waved through: %+v gate=%+v", d, d.Gate)
	}
}

func TestRenderHonestySectionsAndScrubbing(t *testing.T) {
	plan := testPlan()
	plan.Rows[0].Path = "/api/notes/{id}?access_token=supersecretvalue"
	plan.Rows[0].Owner = "alice\x1b[31m"
	base := snapshot(t, testPlan(), nil)
	cur := snapshot(t, plan, []permcoverage.Executed{cleanExec("r1")})
	// Tuple differs (path/owner changed): added+removed,
	// and neither rendering nor JSON may leak the secret
	// or the escape sequence.
	d, err := Compare(base, cur, Options{})
	if err != nil {
		t.Fatal(err)
	}
	text := RenderText(d)
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"supersecretvalue", "access_token", "\x1b[31m"} {
		if strings.Contains(text, leak) || strings.Contains(string(raw), leak) {
			t.Errorf("leaked %q", leak)
		}
	}
	for _, want := range []string{
		"authenticity is not verified", "REGRESSIONS (", "PLAN DRIFT",
		"REMOVED ROWS (", "ADDED ROWS (", "AMBIGUOUS (",
		"IMPROVEMENTS (", "NEUTRAL (", "No regression is not a clean bill of health",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("render missing %q:\n%s", want, text)
		}
	}
}

func TestDeterministicUnderRowShuffle(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")})
	cur := snapshot(t, testPlan(), []permcoverage.Executed{confirmed("r2"), cleanExec("r3")})
	shuffled := cur
	shuffled.Rows = append([]permcoverage.RowResult{}, cur.Rows...)
	for i, j := 0, len(shuffled.Rows)-1; i < j; i, j = i+1, j-1 {
		shuffled.Rows[i], shuffled.Rows[j] = shuffled.Rows[j], shuffled.Rows[i]
	}
	d1, err := Compare(base, cur, Options{})
	if err != nil {
		t.Fatal(err)
	}
	d2, err := Compare(base, shuffled, Options{})
	if err != nil {
		t.Fatal(err)
	}
	j1, _ := json.Marshal(d1)
	j2, _ := json.Marshal(d2)
	if string(j1) != string(j2) {
		t.Fatalf("shuffle changed diff:\n%s\n%s", j1, j2)
	}
}

func FuzzParseReportSelfDiff(f *testing.F) {
	plan := testPlan()
	rep, err := permcoverage.Account(plan, []permcoverage.Executed{cleanExec("r1")})
	if err != nil {
		f.Fatal(err)
	}
	seed, err := json.Marshal(rep)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"notice":"x"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		parsed, err := permcoverage.ParseReport(raw)
		if err != nil {
			return
		}
		d, err := Compare(parsed, parsed, Options{})
		if err != nil {
			t.Fatalf("self-diff refused a parsed report: %v", err)
		}
		if d.Regressions != 0 || d.Added != 0 || d.Removed != 0 || d.MatchedRows != parsed.Summary.Planned {
			t.Fatalf("self-diff not clean: %+v", d)
		}
		if _, err := json.Marshal(d); err != nil {
			t.Fatal(err)
		}
		_ = RenderText(d)
	})
}

func BenchmarkCompare(b *testing.B) {
	rows := make([]permplan.Row, 0, 2000)
	for i := 0; i < 2000; i++ {
		rows = append(rows, permplan.Row{
			ID: "r" + itoa(i), Method: "GET", Path: "/api/notes/{id}",
			Owner: "owner" + itoa(i), AccessedAs: "bob",
			Relation: "equal_privilege", Expectation: "expected_denied",
			Class: "read", Tier: "P3", Priority: 10,
		})
	}
	plan := permplan.Plan{Rows: rows, Summary: permplan.Summary{Rows: len(rows)}}
	base, err := permcoverage.Account(plan, nil)
	if err != nil {
		b.Fatal(err)
	}
	var recs []permcoverage.Executed
	for i := 0; i < 1000; i++ {
		recs = append(recs, cleanExec("r"+itoa(i)))
	}
	cur, err := permcoverage.Account(plan, recs)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Compare(base, cur, Options{FailOnRegression: true}); err != nil {
			b.Fatal(err)
		}
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [12]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}

func TestAddedUnsettledAndGateOnRemovedDrift(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")})
	bigger := testPlan()
	bigger.Rows = append(bigger.Rows, permplan.Row{
		ID: "r5", Method: "GET", Path: "/api/invoices/{id}", Owner: "alice",
		AccessedAs: "bob", Relation: "equal_privilege",
		Expectation: "expected_denied", Class: "read", Tier: "P2", Priority: 60,
	})
	bigger.Summary.Rows = len(bigger.Rows)
	cur := snapshot(t, bigger, []permcoverage.Executed{
		cleanExec("r1"),
		{RowID: "r5", Verdict: "CONFIRMED"}, // candidate
	})
	d, err := Compare(base, cur, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if d.Ambiguous != 1 || d.Added != 1 {
		t.Fatalf("added candidate = %+v", d.Changes)
	}
	// Removed rows trip the regression gate even when
	// coverage percent rises by denominator shrink.
	small := testPlan()
	small.Rows = small.Rows[:1]
	small.Summary.Rows = 1
	curSmall := snapshot(t, small, []permcoverage.Executed{cleanExec("r1")})
	full := snapshot(t, testPlan(), []permcoverage.Executed{
		cleanExec("r1"), cleanExec("r2"), cleanExec("r3"), cleanExec("r4"),
	})
	d, err = Compare(full, curSmall, Options{FailOnRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	if !d.Gate.Tripped {
		t.Fatalf("denominator shrink passed gate: %+v", d.Gate)
	}
	// Drift trips it too.
	drifted := testPlan()
	drifted.Rows[0].Tier = "P1"
	curDrift := snapshot(t, drifted, []permcoverage.Executed{cleanExec("r1")})
	// Tier alone is not driftFields; use expectation drift.
	drifted.Rows[0].Expectation = "expected_allowed_or_policy_dependent"
	drifted.Rows[0].Relation = "higher_privilege_access"
	curDrift = snapshot(t, drifted, []permcoverage.Executed{cleanExec("r1")})
	d, err = Compare(base, curDrift, Options{FailOnRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.Drift != 1 || !d.Gate.Tripped {
		t.Fatalf("drift passed gate: %+v %+v", d.Changes, d.Gate)
	}
}

func TestDetailOnlyChangeSurfacedNotEchoed(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{confirmed("r1")})
	unclean := confirmed("r1")
	no := false
	unclean.CleanupVerified = &no
	cur := snapshot(t, testPlan(), []permcoverage.Executed{unclean})
	d, err := Compare(base, cur, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Changes) != 1 || d.Changes[0].Kind != KindAmbiguous {
		t.Fatalf("detail change = %+v", d.Changes)
	}
	if strings.Contains(RenderText(d), "cleanup unverified for this finding") {
		t.Fatal("detail text echoed")
	}
}

func TestWorkListOnlyNewAndLostRows(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1"), cleanExec("r2")})
	cur := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")})
	d, err := Compare(base, cur, Options{})
	if err != nil {
		t.Fatal(err)
	}
	plan := EmitWorkList(cur, d)
	// r2 lost coverage; r3/r4 were untested in both and
	// must not be repeated.
	if len(plan.Checks) != 1 || plan.Checks[0].RowID != "r2" {
		t.Fatalf("worklist = %+v", plan.Checks)
	}
	if !strings.Contains(plan.Notice, "NOT runnable") {
		t.Fatalf("notice = %q", plan.Notice)
	}
}

func TestUnknownReasonAndUntestableMovement(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{
		cleanExec("r1"),
		{RowID: "nope", Verdict: "NOT_CONFIRMED"},
	})
	plan := testPlan()
	plan.Untestable = append(plan.Untestable, permplan.Untestable{
		Method: "GET", Path: "/api/export", Reason: "no_object_ref", Detail: "x",
	})
	cur := snapshot(t, plan, []permcoverage.Executed{
		cleanExec("r1"),
		{RowID: "r2", Verdict: "MAYBE"},
	})
	d, err := Compare(base, cur, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if d.UnknownReasonDelta["row_id_not_in_plan"] != -1 ||
		d.UnknownReasonDelta["unrecognised_verdict"] != 1 {
		t.Fatalf("reason delta = %v", d.UnknownReasonDelta)
	}
	if len(d.UntestableAdded) != 1 || len(d.UntestableRemoved) != 0 {
		t.Fatalf("untestable movement = %v / %v", d.UntestableAdded, d.UntestableRemoved)
	}
	if !strings.Contains(RenderText(d), "untestable added: GET /api/export") {
		t.Fatalf("render missing untestable movement:\n%s", RenderText(d))
	}
}

func TestParseDiffRoundTripAndRefusals(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{confirmed("r1")})
	cur := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1"), confirmed("r3")})
	d, err := Compare(base, cur, Options{FailOnRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseDiff(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Regressions != 1 || !parsed.Gate.Tripped {
		t.Fatalf("parsed = %+v", parsed)
	}
	for name, edited := range map[string]string{
		"regressions hidden": strings.Replace(string(raw), `"regressions":1`, `"regressions":0`, 1),
		"notice forged":      strings.Replace(string(raw), "operator-supplied", "verified", 1),
		"schema bumped":      strings.Replace(string(raw), `"schema_version":1`, `"schema_version":2`, 1),
		"credential field":   strings.Replace(string(raw), `"notice":`, `"token":"abc","notice":`, 1),
		"duplicate key":      strings.Replace(string(raw), `"notice":`, `"notice":"x","notice":`, 1),
	} {
		if edited == string(raw) {
			t.Fatalf("%s: edit did not apply", name)
		}
		if _, err := ParseDiff([]byte(edited)); err == nil {
			t.Errorf("%s: hand-edited diff accepted", name)
		}
	}
}

// Review 2026-12-27 adversarial lane: gate bypasses that
// must stay closed.
func TestReviewGateBypassesClosed(t *testing.T) {
	// 1. Drift hiding a new confirmed.
	base := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r1")})
	drifted := testPlan()
	drifted.Rows[0].ID = "r1-new"
	cur := snapshot(t, drifted, []permcoverage.Executed{confirmed("r1-new")})
	d, err := Compare(base, cur, Options{FailOnNewConfirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.NewConfirmed != 1 || !d.Gate.Tripped {
		t.Fatalf("drift hid new confirmed: %+v gate=%+v", d, d.Gate)
	}
	// 2. Matched row becoming untested trips new-untested.
	cur2 := snapshot(t, testPlan(), nil)
	d, err = Compare(base, cur2, Options{FailOnNewUntested: true})
	if err != nil {
		t.Fatal(err)
	}
	if !d.Gate.Tripped {
		t.Fatalf("coverage loss passed new-untested gate: %+v", d.Gate)
	}
	// 3. Confirmed weakening trips regression gate.
	base3 := snapshot(t, testPlan(), []permcoverage.Executed{confirmed("r1")})
	cur3 := snapshot(t, testPlan(), []permcoverage.Executed{
		{RowID: "r1", Verdict: "CONFIRMED"}, // candidate
	})
	d, err = Compare(base3, cur3, Options{FailOnRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.Regressions != 1 || !d.Gate.Tripped {
		t.Fatalf("confirmed weakening passed: %+v gate=%+v", d.Changes, d.Gate)
	}
	// 5. Unknown-reason swap trips regression gate.
	base5 := snapshot(t, testPlan(), []permcoverage.Executed{
		cleanExec("r1"), {RowID: "nope", Verdict: "NOT_CONFIRMED"},
	})
	cur5 := snapshot(t, testPlan(), []permcoverage.Executed{
		cleanExec("r1"), {RowID: "r2", Verdict: "MAYBE"},
	})
	d, err = Compare(base5, cur5, Options{FailOnRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	if !d.Gate.Tripped {
		t.Fatalf("unknown swap passed: %+v", d.Gate)
	}
	// 6. Conflicting row carrying CONFIRMED counts new.
	cur6 := snapshot(t, testPlan(), []permcoverage.Executed{
		confirmed("r1"), cleanExec("r1"),
	})
	d, err = Compare(base, cur6, Options{FailOnNewConfirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.NewConfirmed != 1 || !d.Gate.Tripped {
		t.Fatalf("conflicting confirmed leg missed: %+v", d)
	}
	// 15. Zero Options is informational.
	d, err = Compare(base, cur, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Gate.Evaluated) != 0 {
		t.Fatalf("zero options evaluated gate: %+v", d.Gate)
	}
}

func TestVolatilityGate(t *testing.T) {
	base := snapshot(t, testPlan(), nil)
	cur := snapshot(t, testPlan(), []permcoverage.Executed{
		cleanExec("r1"), cleanExec("r2"), cleanExec("r3"),
	})
	d, err := Compare(base, cur, Options{MaxChangePercent: 50, MaxChangeSet: true})
	if err != nil {
		t.Fatal(err)
	}
	if !d.Gate.Tripped {
		t.Fatalf("75%% change passed 50%% ceiling: %+v", d.Gate)
	}
	d, err = Compare(base, cur, Options{MaxChangePercent: 75, MaxChangeSet: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.Gate.Tripped {
		t.Fatalf("75%% change tripped 75%% ceiling: %+v", d.Gate)
	}
}

func TestConflictingGainingConfirmedLegTripsRegressionGate(t *testing.T) {
	// Review 2026-12-27: conflicting -> conflicting with a
	// new CONFIRMED leg is ambiguous-kind, but the
	// headline regression gate must still trip.
	base := snapshot(t, testPlan(), []permcoverage.Executed{
		{RowID: "r1", Verdict: "INCONCLUSIVE"},
		{RowID: "r1", Verdict: "NOT_CONFIRMED"},
	})
	cur := snapshot(t, testPlan(), []permcoverage.Executed{
		confirmed("r1"),
		{RowID: "r1", Verdict: "NOT_CONFIRMED"},
	})
	d, err := Compare(base, cur, Options{FailOnRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.NewConfirmed != 1 {
		t.Fatalf("new confirmed = %d, diff %+v", d.NewConfirmed, d)
	}
	if !d.Gate.Tripped {
		t.Fatalf("regression gate passed a new confirmed leg: %+v", d.Gate)
	}
}
