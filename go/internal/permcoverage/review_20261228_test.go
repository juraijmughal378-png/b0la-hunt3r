package permcoverage

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permplan"
)

// Review 2026-12-28 (wave AH, second pass): embedded
// template segments permplan emits must match concrete
// executed paths, unknown-record secrets must not ship in
// JSON, genuine invalid-operation accounting must validate,
// and skeleton/render surfaces must scrub hand-edited input.

func review28Plan(rows ...permplan.Row) permplan.Plan {
	return permplan.Plan{Rows: rows, Summary: permplan.Summary{Rows: len(rows)}}
}

func review28Row(id, method, path, class string) permplan.Row {
	return permplan.Row{
		ID: id, Method: method, Path: path, Owner: "alice", AccessedAs: "bob",
		Relation: "equal_privilege", Expectation: "expected_denied",
		Class: class, Tier: "P3", Priority: 45,
	}
}

func TestReview28EmbeddedTemplateSegmentMatches(t *testing.T) {
	plan := review28Plan(
		review28Row("r1", "GET", "/files/{id}.json", "read"),
		review28Row("r2", "GET", "/files/prefix-{id}", "read"),
		review28Row("r3", "GET", "/notes/{id}:delete", "delete"),
		review28Row("r4", "GET", "/docs/:id.json", "read"),
		review28Row("r5", "GET", "/items/{id:int}", "read"),
	)
	rep, err := Account(plan, []Executed{
		{Method: "GET", Path: "/files/123.json", Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
		{Method: "GET", Path: "/files/prefix-9f2", Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
		{Method: "GET", Path: "/notes/77:delete", Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
		{Method: "GET", Path: "/docs/abc.json", Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
		{Method: "GET", Path: "/items/42", Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.ExecutedRows != 5 || rep.Summary.UnknownExecs != 0 {
		t.Fatalf("embedded-template concrete paths not matched: %+v unknown=%+v", rep.Summary, rep.Unknown)
	}

	// Negative controls: wrong suffix, empty capture,
	// traversal capture and a non-integer for {id:int}
	// stay unknown, never guessed into coverage.
	rep, err = Account(plan, []Executed{
		{Method: "GET", Path: "/files/123.xml", Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
		{Method: "GET", Path: "/files/.json", Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
		{Method: "GET", Path: "/files/%2e%2e.json", Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
		{Method: "GET", Path: "/items/abc", Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.ExecutedRows != 0 || rep.Summary.UnknownExecs != 4 {
		t.Fatalf("negative controls matched: %+v unknown=%+v", rep.Summary, rep.Unknown)
	}

	// Ambiguity is still unknown, not a guess.
	amb := review28Plan(
		review28Row("a1", "GET", "/files/{id}.json", "read"),
		review28Row("a2", "GET", "/files/{name}.json", "read"),
	)
	rep, err = Account(amb, []Executed{
		{Method: "GET", Path: "/files/123.json", Owner: "alice", AccessedAs: "bob", Verdict: "NOT_CONFIRMED"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.UnknownExecs != 1 || rep.Unknown[0].Reason != "tuple_ambiguous_template" {
		t.Fatalf("ambiguous embedded template guessed: %+v", rep.Unknown)
	}
}

func TestReview28UnknownVerdictSecretScrubbed(t *testing.T) {
	assembled := "Bearer " + strings.Repeat("x", 24)
	rep, err := Account(testPlan(), []Executed{
		{RowID: "r1", Verdict: assembled},
		{RowID: "r2", Verdict: "MAYBE"},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), assembled) || strings.Contains(RenderText(rep), assembled) {
		t.Fatalf("secret-shaped verdict echoed: %s", raw)
	}
	// Positive control: a short unrecognised verdict is
	// still stated for the operator.
	found := false
	for _, u := range rep.Unknown {
		if u.Record.Verdict == "MAYBE" {
			found = true
		}
	}
	if !found {
		t.Fatalf("positive control: MAYBE verdict not preserved: %+v", rep.Unknown)
	}
}

func TestReview28GenuineInvalidOperationAccountingValidates(t *testing.T) {
	plan, err := permplan.BuildRequest(permplan.Request{
		Operations: []models.Operation{
			{Method: "", Path: "/notes/{id}"},
			{Method: "", Path: "/files/{id}"},
			{Method: "GET", Path: "/notes/{id}?debug=1"},
		},
		Identities: []permplan.Identity{
			{Label: "alice", Privilege: permplan.Level(10)},
			{Label: "bob", Privilege: permplan.Level(10)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Account(plan, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.UntestableOps != 3 {
		t.Fatalf("untestable ops = %d, want 3 (%+v)", rep.Summary.UntestableOps, rep.Untestable)
	}
	if err := ValidateReport(rep); err != nil {
		t.Fatalf("genuine invalid-operation report refused: %v", err)
	}
	// Negative control: an untestable entry with no reason
	// is still hand-edited.
	rep.Untestable[0].Reason = ""
	if err := ValidateReport(rep); err == nil {
		t.Fatalf("untestable entry without reason accepted")
	}
}

func TestReview28SkeletonAndRenderScrubHandEditedInput(t *testing.T) {
	assembled := "Bearer " + strings.Repeat("y", 24)
	row := review28Row("r1", "GET", "/notes/{id}", "read")
	row.Owner = assembled
	rep := Report{
		Notice: "custom notice " + assembled,
		Rows:   []RowResult{{Row: row, State: StateUntested}},
		Untested: []RowResult{{Row: func() permplan.Row {
			r := row
			r.Path = "/notes/{id}?access_token=REDACTED"
			return r
		}(), State: StateUntested}},
	}
	plan := EmitUntestedPlan(rep)
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), assembled) || strings.Contains(string(raw), "access_token") {
		t.Fatalf("skeleton echoes hand-edited secret/query: %s", raw)
	}
	rendered := RenderText(rep)
	if strings.Contains(rendered, assembled) || !strings.Contains(rendered, Notice) {
		t.Fatalf("render echoes hand-edited notice instead of canonical notice")
	}
	// Positive control: an ordinary skeleton is unchanged.
	clean := EmitUntestedPlan(Report{Untested: []RowResult{
		{Row: review28Row("r9", "DELETE", "/notes/{id}", "delete"), State: StateUntested},
	}})
	if len(clean.Checks) != 1 || clean.Checks[0].WriteURL != "https://TARGET/notes/{id}" ||
		clean.Checks[0].Owner != "alice" || clean.Checks[0].Kind != "write" {
		t.Fatalf("positive control skeleton changed: %+v", clean.Checks)
	}
}

func TestReview28ParseNullAndInvalidUTF8Refused(t *testing.T) {
	if _, err := ParsePlan([]byte("null")); err == nil {
		t.Errorf("ParsePlan(null) accepted as an empty plan")
	}
	if _, err := ParseExecuted([]byte("null")); err == nil {
		t.Errorf("ParseExecuted(null) accepted as an empty record")
	}
	if _, err := ParseExecuted([]byte("[{\"verdict\":\"NOT_CONFIRMED\xff\"}]")); err == nil {
		t.Errorf("ParseExecuted accepted invalid UTF-8")
	}
	// Positive controls.
	recs, err := ParseExecuted([]byte("[]"))
	if err != nil || len(recs) != 0 {
		t.Errorf("positive control ParseExecuted([]) = %v, %v", recs, err)
	}
	if _, err := ParseExecuted([]byte(`[{"verdict":"NOT_CONFIRMED"}]`)); err != nil {
		t.Errorf("positive control ParseExecuted valid record: %v", err)
	}
}
