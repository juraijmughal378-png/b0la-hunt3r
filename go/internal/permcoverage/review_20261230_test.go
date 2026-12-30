package permcoverage

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permplan"
)

// Review 2026-12-30 lane P wave2: the coverage gate
// judged a row's class only against the enum, never
// against its method/path — a GET delete-action row (or
// a DELETE row) relabelled "read" accounted as a read,
// confirmed on an object_read record, and emitted a
// read skeleton check with no restore leg.
func TestReview20261230ClassRecomputedFromMethodPath(t *testing.T) {
	row := func(method, path, class string) permplan.Row {
		return permplan.Row{
			ID: "r1", Method: method, Path: path, Owner: "alice", AccessedAs: "bob",
			Relation: "equal_privilege", Expectation: "expected_denied",
			Class: class, Tier: "P3", Priority: 45,
		}
	}
	for _, r := range []permplan.Row{
		row("GET", "/notes/{id}/delete", "read"),
		row("DELETE", "/notes/{id}", "read"),
		row("GET", "/notes/{id}", "delete"),
		row("PUT", "/notes/{id}", "read"),
	} {
		plan := permplan.Plan{Rows: []permplan.Row{r}, Summary: permplan.Summary{Rows: 1}}
		if _, err := Account(plan, nil); err == nil {
			t.Fatalf("%s %s class=%s accepted by Account", r.Method, r.Path, r.Class)
		}
	}
	// A hand-edited report carrying the relabel is
	// refused by ValidateReport too.
	plan := permplan.Plan{
		Rows:    []permplan.Row{row("GET", "/notes/{id}/delete", "delete")},
		Summary: permplan.Summary{Rows: 1},
	}
	rep, err := Account(plan, nil)
	if err != nil {
		t.Fatal(err)
	}
	rep.Rows[0].Row.Class = "read"
	rep.Untested[0].Row.Class = "read"
	rep.Summary.ByClass = map[string]Breakdown{"read": {Planned: 1, Untested: 1}}
	if err := ValidateReport(rep); err == nil {
		t.Fatal("report with delete row relabelled read passed ValidateReport")
	}
	// Positive controls: correctly classed rows account,
	// including the folded spelling Account canonicalises.
	plan.Rows[0].Class = "Delete"
	rep, err = Account(plan, nil)
	if err != nil {
		t.Fatalf("positive control refused: %v", err)
	}
	if rep.Summary.ByClass["delete"].Planned != 1 {
		t.Fatalf("positive control breakdown: %+v", rep.Summary.ByClass)
	}
	if err := ValidateReport(rep); err != nil {
		t.Fatalf("positive control report refused: %v", err)
	}
}

// Review 2026-12-30 lane P wave2: duplicate keys were
// rejected folded, but case-variant field spellings
// ("ROWS", "VERDICT") were silently accepted by
// ParsePlan/ParseExecuted, unlike the permplan request
// parser and the report shape check. Field names are
// exact on every surface.
func TestReview20261230ExactFieldSpellings(t *testing.T) {
	if _, err := ParsePlan([]byte(`{"ROWS":[],"SUMMARY":{"rows":0}}`)); err == nil {
		t.Fatal("ParsePlan accepted case-variant field spellings")
	}
	if _, err := ParseExecuted([]byte(`[{"ROW_ID":"r1","VERDICT":"NOT_CONFIRMED"}]`)); err == nil {
		t.Fatal("ParseExecuted accepted case-variant field spellings")
	}
	// Positive controls: exact spellings still parse,
	// including breakdown map keys in a genuine plan.
	if _, err := ParsePlan([]byte(
		`{"rows":[],"summary":{"rows":0,"by_class":{"read":0},"by_tier":{"P1":0}}}`)); err != nil {
		t.Fatalf("positive control ParsePlan: %v", err)
	}
	recs, err := ParseExecuted([]byte(`[{"row_id":"r1","verdict":"NOT_CONFIRMED"}]`))
	if err != nil || len(recs) != 1 {
		t.Fatalf("positive control ParseExecuted: %v %+v", err, recs)
	}
	// Genuine marshalled plan/report JSON round-trips:
	// every key genuine output emits is exact-listed.
	raw, err := json.Marshal(testPlan())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePlan(raw); err != nil {
		t.Fatalf("genuine plan JSON refused: %v", err)
	}
	rep, err := Account(testPlan(), recs)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("genuine report JSON refused: %v", err)
	}
}

// Review 2026-12-30 lane P wave2: duplicate object refs
// differing only in name case passed the coverage gate
// (permplan.Verify folds ref names; ValidateReport did
// not), so Account could emit a report its own gate
// should refuse.
func TestReview20261230DuplicateRefFolded(t *testing.T) {
	r := permplan.Row{
		ID: "r1", Method: "GET", Path: "/notes/{id}", Owner: "alice", AccessedAs: "bob",
		Relation: "equal_privilege", Expectation: "expected_denied",
		Class: "read", Tier: "P3", Priority: 45,
		ObjectRefs: []permplan.Ref{
			{Location: "path", Name: "Id"},
			{Location: "path", Name: "id"},
		},
	}
	plan := permplan.Plan{Rows: []permplan.Row{r}, Summary: permplan.Summary{Rows: 1}}
	if _, err := Account(plan, nil); err == nil {
		t.Fatal("Account accepted folded duplicate object refs")
	}
	// Positive control: distinct refs account cleanly.
	r.ObjectRefs[1].Name = "ownerId"
	plan.Rows[0] = r
	if _, err := Account(plan, nil); err != nil {
		t.Fatalf("positive control refused: %v", err)
	}
}
