package permcoverage

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permplan"
)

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

func TestAccountCoverageAndStates(t *testing.T) {
	rep, err := Account(testPlan(), []Executed{
		{RowID: "r1", Verdict: "NOT_CONFIRMED"},
		{Method: "delete", Path: "/api/notes/{id}", Owner: "alice", AccessedAs: "bob", Verdict: "CONFIRMED", Reportable: true, Rule: "state_deleted_by_other"},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := rep.Summary
	if s.Planned != 4 || s.ExecutedRows != 2 || s.Untested != 2 || s.CoveragePercent != 50 {
		t.Fatalf("summary = %+v", s)
	}
	if s.Confirmed != 1 || s.NotConfirmed != 1 || s.Complete {
		t.Fatalf("states = %+v", s)
	}
	if s.UntestableOps != 1 || len(rep.Untestable) != 1 {
		t.Fatalf("untestable dropped: %+v", s)
	}
	// Untested priority order: r4 (80) before r3 (50).
	if rep.Untested[0].Row.ID != "r4" || rep.Untested[1].Row.ID != "r3" {
		t.Fatalf("untested order = %s,%s", rep.Untested[0].Row.ID, rep.Untested[1].Row.ID)
	}
	if s.ByClass["delete"].Executed != 1 || s.ByClass["write"].Untested != 1 {
		t.Fatalf("by class = %+v", s.ByClass)
	}
}

func TestAccountComplete(t *testing.T) {
	var recs []Executed
	for _, id := range []string{"r1", "r2", "r3", "r4"} {
		recs = append(recs, Executed{RowID: id, Verdict: "NOT_CONFIRMED"})
	}
	rep, err := Account(testPlan(), recs)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Summary.Complete || rep.Summary.CoveragePercent != 100 {
		t.Fatalf("not complete: %+v", rep.Summary)
	}
}

func TestDemotedNonConfirmingRule(t *testing.T) {
	for _, rule := range []string{"shared_baseline", "Shared-Baseline", "graphql_binding_mismatch", "systematic_refusal"} {
		rep, err := Account(testPlan(), []Executed{
			{RowID: "r1", Verdict: "CONFIRMED", Reportable: true, Rule: rule},
		})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Summary.Confirmed != 0 || rep.Summary.Demoted != 1 {
			t.Fatalf("rule %s counted as finding: %+v", rule, rep.Summary)
		}
	}
}

func TestCandidateAndInconclusive(t *testing.T) {
	rep, err := Account(testPlan(), []Executed{
		{RowID: "r1", Verdict: "CONFIRMED"}, // not reportable
		{RowID: "r2", Verdict: "INCONCLUSIVE"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Candidate != 1 || rep.Summary.Inconclusive != 1 || rep.Summary.Confirmed != 0 {
		t.Fatalf("%+v", rep.Summary)
	}
}

func TestConflictingDuplicatesNeverResolveToFinding(t *testing.T) {
	rep, err := Account(testPlan(), []Executed{
		{RowID: "r1", Verdict: "CONFIRMED", Reportable: true, Rule: "canary_marker_match"},
		{RowID: "r1", Verdict: "NOT_CONFIRMED"},
		{RowID: "r2", Verdict: "NOT_CONFIRMED"},
		{RowID: "r2", Verdict: "NOT_CONFIRMED"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Conflicting != 1 || rep.Summary.Confirmed != 0 || rep.Summary.DuplicateRows != 2 {
		t.Fatalf("%+v", rep.Summary)
	}
}

func TestUnknownExecutions(t *testing.T) {
	rep, err := Account(testPlan(), []Executed{
		{RowID: "nope", Verdict: "CONFIRMED", Reportable: true},
		{RowID: "r1", Method: "POST", Verdict: "NOT_CONFIRMED"}, // tuple mismatch
		{Method: "GET", Path: "/api/other", Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
		{RowID: "r2", Verdict: "MAYBE"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.UnknownExecs != 4 || rep.Summary.ExecutedRows != 0 || rep.Summary.Confirmed != 0 {
		t.Fatalf("%+v unknown=%+v", rep.Summary, rep.Unknown)
	}
	reasons := map[string]bool{}
	for _, u := range rep.Unknown {
		reasons[u.Reason] = true
	}
	for _, want := range []string{"row_id_not_in_plan", "row_id_tuple_mismatch", "tuple_not_in_plan", "unrecognised_verdict"} {
		if !reasons[want] {
			t.Fatalf("missing reason %s in %v", want, reasons)
		}
	}
}

func TestDisguisedVerdictNormalised(t *testing.T) {
	rep, err := Account(testPlan(), []Executed{
		{RowID: "r1", Verdict: "con\u200bfirmed", Reportable: true, Rule: "shared_baseline"},
		{RowID: "r2", Verdict: "not-confirmed"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Disguised CONFIRMED still demotes beside the rule.
	if rep.Summary.Demoted != 1 || rep.Summary.NotConfirmed != 1 || rep.Summary.Confirmed != 0 {
		t.Fatalf("%+v", rep.Summary)
	}
}

func TestHandEditedPlanRefused(t *testing.T) {
	plan := testPlan()
	plan.Summary.Rows = 1 // shrink denominator
	if _, err := Account(plan, nil); err == nil {
		t.Fatal("shrunk plan accepted")
	}
	plan = testPlan()
	plan.Rows[1].ID = "r1"
	if _, err := Account(plan, nil); err == nil {
		t.Fatal("duplicate row id accepted")
	}
	plan = testPlan()
	plan.Rows[0].AccessedAs = "alice"
	if _, err := Account(plan, nil); err == nil {
		t.Fatal("self-pair accepted")
	}
}

func TestParseStrict(t *testing.T) {
	if _, err := ParseExecuted([]byte(`[{"row_id":"r1","verdict":"CONFIRMED","token":"secret"}]`)); err == nil {
		t.Fatal("credential field accepted")
	} else if strings.Contains(err.Error(), "secret") {
		t.Fatalf("error echoes value: %v", err)
	}
	if _, err := ParseExecuted([]byte(`[{"row_id":"r1","row_id":"r2","verdict":"CONFIRMED"}]`)); err == nil {
		t.Fatal("duplicate key accepted")
	}
	if _, err := ParseExecuted([]byte(`[] trailing`)); err == nil {
		t.Fatal("trailing data accepted")
	}
	recs, err := ParseExecuted([]byte(`{"results":[{"row_id":"r1","verdict":"NOT_CONFIRMED"}]}`))
	if err != nil || len(recs) != 1 {
		t.Fatalf("wrapped form: %v %v", recs, err)
	}
	raw, _ := json.Marshal(testPlan())
	plan, err := ParsePlan(raw)
	if err != nil || len(plan.Rows) != 4 {
		t.Fatalf("plan round trip: %v", err)
	}
	if _, err := ParsePlan([]byte(`{"rows":[],"summary":{"rows":0},"auth":"x"}`)); err == nil {
		t.Fatal("plan unknown field accepted")
	}
}

func TestRenderHonestyAndSections(t *testing.T) {
	rep, err := Account(testPlan(), []Executed{{RowID: "r1", Verdict: "NOT_CONFIRMED"}})
	if err != nil {
		t.Fatal(err)
	}
	out := RenderText(rep)
	for _, want := range []string{
		"authenticity is not verified",
		"Plan coverage is not app coverage",
		"UNTESTED ROWS (3)",
		"UNKNOWN EXECUTIONS (0)",
		"UNTESTABLE BY SWAP (1)",
		"complete: NO",
		"coverage: 25.0%",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("render missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "signature verified") {
		t.Fatal("overclaim")
	}
}

func TestRenderStripsControlChars(t *testing.T) {
	plan := testPlan()
	plan.Rows[0].Path = "/api/\x1b[31mnotes"
	rep, err := Account(plan, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(RenderText(rep), "\x1b") {
		t.Fatal("escape sequence rendered")
	}
}

func TestEmptyPlanNotComplete(t *testing.T) {
	rep, err := Account(permplan.Plan{Summary: permplan.Summary{Rows: 0}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Complete || rep.Summary.CoveragePercent != 0 {
		t.Fatalf("empty plan complete: %+v", rep.Summary)
	}
}

func TestExpectedAccessNotAFinding(t *testing.T) {
	plan := testPlan()
	plan.Rows[3].Relation = "higher_privilege_access"
	plan.Rows[3].Expectation = "expected_allowed_or_policy_dependent"
	rep, err := Account(plan, []Executed{
		{RowID: "r4", Verdict: "CONFIRMED", Reportable: true, Rule: "canary_marker_match"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Confirmed != 0 || rep.Summary.ExpectedAccess != 1 {
		t.Fatalf("higher-privilege access counted as finding: %+v", rep.Summary)
	}
}

func TestClassMismatchIsUnknown(t *testing.T) {
	rep, err := Account(testPlan(), []Executed{
		{RowID: "r2", Verdict: "CONFIRMED", Reportable: true, Class: "object_read", Rule: "canary_marker_match"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Confirmed != 0 || rep.Summary.UnknownExecs != 1 || rep.Unknown[0].Reason != "class_mismatch" {
		t.Fatalf("%+v %+v", rep.Summary, rep.Unknown)
	}
}

func TestOneDemotingRecordDemotesRow(t *testing.T) {
	rep, err := Account(testPlan(), []Executed{
		{RowID: "r1", Verdict: "CONFIRMED", Reportable: true, Rule: "canary_marker_match"},
		{RowID: "r1", Verdict: "CONFIRMED", Reportable: true, Rule: "shared_baseline"},
		{RowID: "r3", Verdict: "CONFIRMED", Reportable: true, Rule: "state_altered_by_other"},
		{RowID: "r3", Verdict: "CONFIRMED", Reportable: false, Rule: "state_altered_by_other"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Confirmed != 0 || rep.Summary.Demoted != 1 || rep.Summary.Candidate != 1 {
		t.Fatalf("%+v", rep.Summary)
	}
}

func TestCleanupUnverifiedFlaggedOnFinding(t *testing.T) {
	no := false
	rep, err := Account(testPlan(), []Executed{
		{RowID: "r2", Verdict: "CONFIRMED", Reportable: true, Rule: "state_deleted_by_other", CleanupVerified: &no},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Confirmed != 1 {
		t.Fatalf("%+v", rep.Summary)
	}
	if !strings.Contains(RenderText(rep), "cleanup unverified for this finding") {
		t.Fatal("cleanup failure not flagged on the finding")
	}
}

func TestConcretePathTemplateMatch(t *testing.T) {
	rep, err := Account(testPlan(), []Executed{
		{Method: "GET", Path: "/api/notes/12345", Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
		{Method: "GET", Path: "/api/notes/12345/extra", Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
		{Method: "GET", Path: "/api/notes/", Owner: "bob", AccessedAs: "alice", Verdict: "NOT_CONFIRMED"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.ExecutedRows != 1 || rep.Summary.UnknownExecs != 2 {
		t.Fatalf("%+v unknown=%+v", rep.Summary, rep.Unknown)
	}
}

func TestAmbiguousTemplateIsUnknown(t *testing.T) {
	plan := testPlan()
	plan.Rows = append(plan.Rows, permplan.Row{
		ID: "r5", Method: "GET", Path: "/api/notes/recent", Owner: "alice",
		AccessedAs: "bob", Relation: "equal_privilege", Expectation: "expected_denied",
		Class: "read", Tier: "P3", Priority: 5,
	})
	plan.Summary.Rows = len(plan.Rows)
	rep, err := Account(plan, []Executed{
		{Method: "GET", Path: "/api/notes/recent", Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Exact tuple wins over the template row.
	if rep.Summary.ExecutedRows != 1 || rep.Summary.UnknownExecs != 0 {
		t.Fatalf("%+v", rep.Summary)
	}
	for _, r := range rep.Rows {
		if r.Row.ID == "r5" && r.State == StateUntested {
			t.Fatal("exact row left untested")
		}
	}
}

func TestParseCaseVariantDuplicateKeyRefused(t *testing.T) {
	if _, err := ParseExecuted([]byte(`[{"row_id":"r1","ROW_ID":"r2","verdict":"CONFIRMED"}]`)); err == nil {
		t.Fatal("case-variant duplicate key accepted")
	}
	if _, err := ParseExecuted([]byte("[{\"row_id\":\"r1\",\"verdict\":\"CONFIRMED\",\"reportable\":t\x00}]")); err == nil {
		t.Fatal("malformed JSON accepted")
	}
}

func TestEmitUntestedPlanSkeleton(t *testing.T) {
	rep, err := Account(testPlan(), []Executed{{RowID: "r1", Verdict: "NOT_CONFIRMED"}})
	if err != nil {
		t.Fatal(err)
	}
	plan := EmitUntestedPlan(rep)
	if len(plan.Checks) != 3 {
		t.Fatalf("checks = %d, want 3 untested", len(plan.Checks))
	}
	if !strings.Contains(plan.Notice, "NOT runnable") {
		t.Fatalf("notice = %q", plan.Notice)
	}
	// Priority order: r2 (90) first.
	if plan.Checks[0].RowID != "r2" || plan.Checks[0].Kind != "write" {
		t.Fatalf("first check = %+v", plan.Checks[0])
	}
	for _, c := range plan.Checks {
		if !strings.HasPrefix(c.WriteURL, "https://TARGET/") || c.Todo == "" {
			t.Fatalf("check not a labelled skeleton: %+v", c)
		}
	}
}

func TestUnknownRecordNameRedacted(t *testing.T) {
	rep, err := Account(testPlan(), []Executed{
		{RowID: "nope", Name: "Bearer abcdefghijklmnopqrstuvwxyz", Verdict: "CONFIRMED"},
		{RowID: "nope2", Name: "my check", Verdict: "CONFIRMED"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Unknown[0].Record.Name != "(redacted)" || rep.Unknown[1].Record.Name != "my check" {
		t.Fatalf("names = %q %q", rep.Unknown[0].Record.Name, rep.Unknown[1].Record.Name)
	}
}
