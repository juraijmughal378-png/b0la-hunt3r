package permcoverage

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permplan"
)

// Review 2026-12-26 (final lane): adversarial probes of
// the package built today. Each test pins a hole that
// was confirmed failing before the fix, with positive
// controls so genuine records still account.

func TestReviewDisguisedPlanClassStillJudged(t *testing.T) {
	plan := testPlan()
	plan.Rows[1].Class = "Delete" // disguised delete row
	rep, err := Account(plan, []Executed{
		{RowID: "r2", Verdict: "CONFIRMED", Reportable: true, Class: "object_read", Rule: "canary_marker_match"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Confirmed != 0 || rep.Summary.UnknownExecs != 1 {
		t.Fatalf("read proof covered disguised delete row: %+v", rep.Summary)
	}
	// Positive control: matching class still confirms.
	rep, err = Account(plan, []Executed{
		{RowID: "r2", Verdict: "CONFIRMED", Reportable: true, Class: "object_delete", Rule: "state_deleted_by_other"},
	})
	if err != nil || rep.Summary.Confirmed != 1 {
		t.Fatalf("genuine delete proof refused: %v %+v", err, rep.Summary)
	}
}

func TestReviewUnknownPlanClassAndEmptyFieldsRefused(t *testing.T) {
	plan := testPlan()
	plan.Rows[0].Class = "bogus"
	if _, err := Account(plan, nil); err == nil {
		t.Fatal("unknown plan class accepted")
	}
	plan = testPlan()
	plan.Rows[0].Method, plan.Rows[0].Path = "", ""
	plan.Rows[0].Owner, plan.Rows[0].AccessedAs = "", "bob"
	if _, err := Account(plan, []Executed{{Verdict: "NOT_CONFIRMED"}}); err == nil {
		t.Fatal("empty-field plan row accepted and coverable by empty record")
	}
}

func TestReviewVerdictTrailingJunkNotCounted(t *testing.T) {
	for _, v := range []string{"CONFIRMED2", "(CONFIRMED)", "CONFIRMED!", "1CONFIRMED", "CONFIRMED."} {
		rep, err := Account(testPlan(), []Executed{
			{RowID: "r1", Verdict: v, Reportable: true, Rule: "canary_marker_match"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Summary.Confirmed != 0 || rep.Summary.UnknownExecs != 1 {
			t.Fatalf("verdict %q counted: %+v", v, rep.Summary)
		}
	}
	// Positive controls: separator/ZW spellings still fold.
	rep, err := Account(testPlan(), []Executed{
		{RowID: "r1", Verdict: "not-confirmed"},
		{RowID: "r2", Verdict: "con\u200bfirmed", Reportable: true, Rule: "shared_baseline"},
	})
	if err != nil || rep.Summary.NotConfirmed != 1 || rep.Summary.Demoted != 1 {
		t.Fatalf("genuine spellings refused: %v %+v", err, rep.Summary)
	}
}

func TestReviewUnknownRecordSecretsScrubbed(t *testing.T) {
	rep, err := Account(testPlan(), []Executed{
		{RowID: "nope", Name: "check ghp_abcdefghijklmnopqrstuvwxyz0123456789",
			Method: "GET", Path: "/api/notes/1?access_token=supersecretvalue",
			Owner: "sk_" + "live_abcdefghijklmnopqrstuvwxyz", AccessedAs: "bob",
			Verdict: "CONFIRMED", Rule: "whsec_abcdefghijklmnopqrstuvwxyz"},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	out := RenderText(rep) + string(raw)
	for _, leak := range []string{"ghp_", "supersecretvalue", "sk_live_", "whsec_"} {
		if strings.Contains(out, leak) {
			t.Fatalf("secret %q leaked into report:\n%s", leak, out)
		}
	}
	// Positive control: ordinary unknown record stays readable.
	rep, err = Account(testPlan(), []Executed{
		{RowID: "nope", Name: "my check", Method: "GET", Path: "/api/other",
			Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
	})
	if err != nil || !strings.Contains(RenderText(rep), "/api/other") {
		t.Fatalf("ordinary unknown record mangled: %v", err)
	}
}

func TestReviewParseErrorDoesNotEchoSecretKey(t *testing.T) {
	secretKey := "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	_, err := ParseExecuted([]byte(`[{"` + secretKey + `":"x","` + secretKey + `":"y","verdict":"CONFIRMED"}]`))
	if err == nil {
		t.Fatal("duplicate secret key accepted")
	}
	if strings.Contains(err.Error(), "ghp_") {
		t.Fatalf("error echoes secret-shaped key: %v", err)
	}
	_, err = ParseExecuted([]byte(`[{"row_id":"r1","verdict":"CONFIRMED","sk_"+"live_abcdefghijklmnopqrstuvwxyz":"x"}]`))
	if err == nil || strings.Contains(err.Error(), "sk_live_") {
		t.Fatalf("unknown-field error echoes secret-shaped key: %v", err)
	}
}

func TestReviewTemplateMatchRejectsTraversalAndQuery(t *testing.T) {
	rep, err := Account(testPlan(), []Executed{
		{Method: "GET", Path: "/api/notes/..", Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
		{Method: "GET", Path: "/api/notes/%2e%2e", Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
		{Method: "GET", Path: "/api/notes/123?debug=1", Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
		{Method: "GET", Path: "/api/notes/123", Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.ExecutedRows != 1 || rep.Summary.UnknownExecs != 3 {
		t.Fatalf("traversal/query segment template-matched: %+v", rep.Summary)
	}
}

func TestReviewUntestableSummaryClaimNotHidden(t *testing.T) {
	plan := testPlan()
	plan.Summary.Untestable = 5 // summary claims 5, list carries 1
	rep, err := Account(plan, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.UntestableOps != 5 {
		t.Fatalf("untestable claim hidden: %+v", rep.Summary)
	}
	if !strings.Contains(RenderText(rep), "5 claimed, 1 listed") {
		t.Fatalf("render does not state incomplete untestable list:\n%s", RenderText(rep))
	}
}

func TestReviewPlanRowBound(t *testing.T) {
	rows := make([]permplan.Row, 100001)
	for i := range rows {
		rows[i] = permplan.Row{
			ID: "r", Method: "GET", Path: "/api/notes/{id}",
			Owner: "alice", AccessedAs: "bob", Class: "read",
		}
	}
	plan := permplan.Plan{Rows: rows, Summary: permplan.Summary{Rows: len(rows)}}
	if _, err := Account(plan, nil); err == nil {
		t.Fatal("unbounded plan rows accepted")
	}
}
