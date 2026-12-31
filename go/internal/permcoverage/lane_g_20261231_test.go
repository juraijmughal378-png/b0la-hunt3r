package permcoverage

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permplan"
)

// Lane G 2026-12-31: ValidateReport recounts states and
// breakdowns, but unknown-entry reason/matched coherence,
// unknown index order, untestable reason/detail, row
// object refs and row detail were free-form. A hand edit
// could attach a matched row to a not-in-plan unknown,
// invent an untestable reason, plan a credential ref, or
// plant secret-shaped detail text the renderer echoes.
func TestLaneG20261231ValidateReportCoherence(t *testing.T) {
	base := func() Report {
		rep, err := Account(testPlan(), []Executed{
			{RowID: "r1", Verdict: "NOT_CONFIRMED"},
			{RowID: "nope", Verdict: "CONFIRMED", Reportable: true, Rule: "canary_marker_match"},
			{RowID: "alsono", Verdict: "NOT_CONFIRMED"},
		})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	if err := ValidateReport(base()); err != nil {
		t.Fatalf("positive control: genuine report refused: %v", err)
	}
	rep := base()
	if len(rep.Unknown) != 2 || len(rep.Untestable) != 1 {
		t.Fatalf("fixture shape unknown=%d untestable=%d", len(rep.Unknown), len(rep.Untestable))
	}

	// row_id_not_in_plan carries no matched row.
	rep = base()
	rep.Unknown[0].Matched = "r1"
	if err := ValidateReport(rep); err == nil {
		t.Error("ValidateReport accepted matched_row_id on row_id_not_in_plan")
	}
	// Unknown entries stay in execution-index order.
	rep = base()
	rep.Unknown[0], rep.Unknown[1] = rep.Unknown[1], rep.Unknown[0]
	if err := ValidateReport(rep); err == nil {
		t.Error("ValidateReport accepted out-of-order unknown indexes")
	}
	// Untestable reason is a closed set.
	rep = base()
	rep.Untestable[0].Reason = "all_clear"
	if err := ValidateReport(rep); err == nil {
		t.Error("ValidateReport accepted invented untestable reason")
	}
	// Untestable path/detail carry no secret material.
	rep = base()
	rep.Untestable[0].Path = "/api/me?token=hunter2"
	if err := ValidateReport(rep); err == nil {
		t.Error("ValidateReport accepted secret-shaped untestable path")
	}
	rep = base()
	rep.Untestable[0].Detail = "token=hunter2"
	if err := ValidateReport(rep); err == nil {
		t.Error("ValidateReport accepted secret-shaped untestable detail")
	}
	// A credential-shaped object ref is never planned.
	rep = base()
	for i := range rep.Rows {
		if rep.Rows[i].Row.ID == "r1" {
			rep.Rows[i].Row.ObjectRefs = []permplan.Ref{{Location: "header", Name: "authorization"}}
		}
	}
	// Keep the untested copy consistent if r1 is listed.
	for i := range rep.Untested {
		if rep.Untested[i].Row.ID == "r1" {
			rep.Untested[i].Row.ObjectRefs = []permplan.Ref{{Location: "header", Name: "authorization"}}
		}
	}
	if err := ValidateReport(rep); err == nil {
		t.Error("ValidateReport accepted credential-shaped object ref")
	}
	// Row detail is derived text, not a secret carrier.
	rep = base()
	rep.Rows[0].Detail = "token=hunter2"
	for i := range rep.Untested {
		if rep.Untested[i].Row.ID == rep.Rows[0].Row.ID {
			rep.Untested[i].Detail = rep.Rows[0].Detail
		}
	}
	if err := ValidateReport(rep); err == nil {
		t.Error("ValidateReport accepted secret-shaped row detail")
	}
}

// Lane G wave 2: unknown records are scrubbed before
// storage, and total executions across rows plus
// unknowns cannot exceed the executed-record bound
// Account enforces on its input.
func TestLaneG20261231UnknownRecordAndExecutionBound(t *testing.T) {
	base := func() Report {
		rep, err := Account(testPlan(), []Executed{
			{RowID: "r1", Verdict: "NOT_CONFIRMED"},
			{Name: "check", RowID: "nope", Verdict: "CONFIRMED", Reportable: true, Rule: "canary_marker_match"},
		})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	if err := ValidateReport(base()); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	rep := base()
	rep.Unknown[0].Record.Name = "token=hunter2"
	if err := ValidateReport(rep); err == nil {
		t.Error("ValidateReport accepted secret-shaped unknown record name")
	}
	rep = base()
	rep.Unknown[0].Record.Path = "/api/notes/7?token=hunter2"
	if err := ValidateReport(rep); err == nil {
		t.Error("ValidateReport accepted unknown record path with secret query")
	}
	rep = base()
	rep.Unknown[0].Record.Rule = "token=hunter2"
	if err := ValidateReport(rep); err == nil {
		t.Error("ValidateReport accepted secret-shaped unknown record rule")
	}
	// Two rows at 60000 executions each: each row is
	// inside its per-row bound, the total is not.
	rep = base()
	n := 0
	for i := range rep.Rows {
		if rep.Rows[i].State != StateUntested {
			rep.Rows[i].Executions = 60000
			n++
		}
	}
	rep.Rows[1].State = StateNotConfirmed
	rep.Rows[1].Verdicts = []string{"NOT_CONFIRMED"}
	rep.Rows[1].Detail = "executed; cross-identity access not confirmed"
	rep.Rows[1].Executions = 60000
	rep.Summary.Untested--
	rep.Summary.NotConfirmed++
	rep.Summary.ExecutedRows++
	rep.Summary.CoveragePercent = float64(rep.Summary.ExecutedRows) * 100 / float64(rep.Summary.Planned)
	rep.Summary.DuplicateRows = 2
	// Breakdowns and untested list must recount too.
	rep.Summary.ByClass = map[string]Breakdown{}
	rep.Summary.ByRelation = map[string]Breakdown{}
	rep.Summary.ByTier = map[string]Breakdown{}
	for _, r := range rep.Rows {
		for _, m := range []struct {
			mp  map[string]Breakdown
			key string
		}{{rep.Summary.ByClass, r.Row.Class}, {rep.Summary.ByRelation, r.Row.Relation}, {rep.Summary.ByTier, r.Row.Tier}} {
			b := m.mp[m.key]
			b.Planned++
			if r.State == StateUntested {
				b.Untested++
			} else {
				b.Executed++
			}
			m.mp[m.key] = b
		}
	}
	rep.Untested = nil
	for _, r := range rep.Rows {
		if r.State == StateUntested {
			rep.Untested = append(rep.Untested, r)
		}
	}
	// Untested list in priority order.
	for i := 1; i < len(rep.Untested); i++ {
		for j := i; j > 0 && rep.Untested[j].Row.Priority > rep.Untested[j-1].Row.Priority; j-- {
			rep.Untested[j], rep.Untested[j-1] = rep.Untested[j-1], rep.Untested[j]
		}
	}
	_ = n
	if err := ValidateReport(rep); err == nil {
		t.Error("ValidateReport accepted executions beyond the executed-record bound")
	}
}

// Lane G wave 3: a nested row member deleted from
// the JSON must not decode as zero.
func TestLaneG20261231RowSecretFieldsAndNestedShape(t *testing.T) {
	base := func() Report {
		rep, err := Account(testPlan(), []Executed{{RowID: "r1", Verdict: "NOT_CONFIRMED"}})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	if err := ValidateReport(base()); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	raw, err := json.Marshal(base())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("positive control parse: %v", err)
	}
	// Delete executions from an untested row (0 is its
	// genuine value, so only shape can refuse).
	mut := strings.Replace(string(raw), `"executions":0,`, ``, 1)
	if mut == string(raw) {
		t.Fatal("mutation did not apply")
	}
	if _, err := ParseReport([]byte(mut)); err == nil {
		t.Error("ParseReport accepted row with executions member deleted")
	}
}

// Lane G wave 4 property: executed-record order never
// changes states or summary (unknown indexes are the
// only order-carrying field), and every report
// round-trips through ParseReport.
func TestLaneG20261231DeterministicUnderShuffle(t *testing.T) {
	recs := []Executed{
		{RowID: "r1", Verdict: "NOT_CONFIRMED"},
		{RowID: "r2", Verdict: "CONFIRMED", Reportable: true, Rule: "state_deleted_by_other"},
		{RowID: "r3", Verdict: "CONFIRMED"},
		{RowID: "ghost", Verdict: "CONFIRMED", Reportable: true, Rule: "canary_marker_match"},
	}
	a, err := Account(testPlan(), recs)
	if err != nil {
		t.Fatal(err)
	}
	rev := append([]Executed{}, recs...)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	b, err := Account(testPlan(), rev)
	if err != nil {
		t.Fatal(err)
	}
	if a.Summary.Planned != b.Summary.Planned ||
		a.Summary.Confirmed != b.Summary.Confirmed ||
		a.Summary.Candidate != b.Summary.Candidate ||
		a.Summary.UnknownExecs != b.Summary.UnknownExecs ||
		a.Summary.CoveragePercent != b.Summary.CoveragePercent {
		t.Errorf("summary differs under shuffle: %+v vs %+v", a.Summary, b.Summary)
	}
	for i := range a.Rows {
		if a.Rows[i].State != b.Rows[i].State {
			t.Errorf("row %d state differs under shuffle", i)
		}
	}
	for _, rep := range []Report{a, b} {
		raw, _ := json.Marshal(rep)
		if _, err := ParseReport(raw); err != nil {
			t.Errorf("genuine report refused: %v", err)
		}
	}
}
