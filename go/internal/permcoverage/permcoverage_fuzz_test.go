package permcoverage

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permplan"
)

// FuzzParseExecuted: arbitrary input must never panic,
// and any record set it yields must account without
// breaking the summary invariant.
func FuzzParseExecuted(f *testing.F) {
	f.Add([]byte(`[{"row_id":"r1","verdict":"CONFIRMED","reportable":true,"rule":"canary_marker_match"}]`))
	f.Add([]byte(`{"results":[{"verdict":"NOT_CONFIRMED"}]}`))
	f.Add([]byte(`[{"verdict":"CONFIRMED","token":"x"}]`))
	f.Add([]byte(`not json`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		recs, err := ParseExecuted(raw)
		if err != nil {
			return
		}
		rep, err := Account(testPlan(), recs)
		if err != nil {
			t.Fatalf("account: %v", err)
		}
		s := rep.Summary
		if s.ExecutedRows+s.Untested != s.Planned {
			t.Fatalf("invariant broken: %+v", s)
		}
		states := s.Confirmed + s.Candidate + s.NotConfirmed +
			s.Inconclusive + s.Demoted + s.Conflicting + s.ExpectedAccess
		if states != s.ExecutedRows {
			t.Fatalf("state sum broken: %+v", s)
		}
		if !strings.Contains(rep.Notice, "authenticity is not verified") {
			t.Fatalf("notice=%q", rep.Notice)
		}
		if _, err := json.Marshal(rep); err != nil {
			t.Fatalf("marshal: %v", err)
		}
		_ = RenderText(rep)
	})
}

// FuzzParsePlan: arbitrary plan-shaped input must never
// panic; a parsed plan either accounts cleanly or is
// refused by validation, never half-accounted.
func FuzzParsePlan(f *testing.F) {
	raw, _ := json.Marshal(testPlan())
	f.Add(raw)
	f.Add([]byte(`{"rows":[],"summary":{"rows":0}}`))
	f.Add([]byte(`{"rows":[],"summary":{"rows":5}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		plan, err := ParsePlan(raw)
		if err != nil {
			return
		}
		rep, err := Account(plan, nil)
		if err != nil {
			return // refused hand-edited plan: fine
		}
		if rep.Summary.Untested != rep.Summary.Planned {
			t.Fatalf("no executions but not all untested: %+v", rep.Summary)
		}
		_ = RenderText(rep)
	})
}

func BenchmarkAccount(b *testing.B) {
	rows := make([]permplan.Row, 0, 2000)
	var recs []Executed
	for i := 0; i < 2000; i++ {
		id := fmt.Sprintf("r%d", i)
		rows = append(rows, permplan.Row{
			ID: id, Method: "GET", Path: fmt.Sprintf("/api/notes/%d/{id}", i%50),
			Owner: "alice", AccessedAs: "bob", Relation: "equal_privilege",
			Class: "read", Tier: "P3", Priority: i % 100,
		})
		if i%2 == 0 {
			recs = append(recs, Executed{RowID: id, Verdict: "NOT_CONFIRMED"})
		}
	}
	// Tuples must be unique: vary owner per row group.
	for i := range rows {
		rows[i].Owner = fmt.Sprintf("owner%d", i)
	}
	plan := permplan.Plan{Rows: rows, Summary: permplan.Summary{Rows: len(rows)}}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Account(plan, recs); err != nil {
			b.Fatal(err)
		}
	}
}
