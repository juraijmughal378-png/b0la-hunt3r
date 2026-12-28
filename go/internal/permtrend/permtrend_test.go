package permtrend

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permplan"
)

func testPlan() permplan.Plan {
	rows := []permplan.Row{
		{ID: "r1", Method: "GET", Path: "/api/notes/{id}", Owner: "alice", AccessedAs: "bob", Relation: "equal_privilege", Expectation: "expected_denied", Class: "read", Tier: "P3", Priority: 10},
		{ID: "r2", Method: "DELETE", Path: "/api/notes/{id}", Owner: "alice", AccessedAs: "bob", Relation: "equal_privilege", Expectation: "expected_denied", Class: "delete", Tier: "P1", Priority: 90},
		{ID: "r3", Method: "PUT", Path: "/api/notes/{id}", Owner: "bob", AccessedAs: "alice", Relation: "equal_privilege", Expectation: "expected_denied", Class: "write", Tier: "P2", Priority: 50},
		{ID: "r4", Method: "GET", Path: "/api/admin/users", Owner: "admin", AccessedAs: "bob", Relation: "lower_privilege_access", Expectation: "expected_denied", Class: "read", Tier: "P1", Priority: 80},
	}
	return permplan.Plan{Rows: rows, Summary: permplan.Summary{Rows: len(rows)}}
}
func snap(t *testing.T, recs ...permcoverage.Executed) permcoverage.Report {
	t.Helper()
	rep, err := permcoverage.Account(testPlan(), recs)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}
func conf(id string) permcoverage.Executed {
	return permcoverage.Executed{RowID: id, Verdict: "CONFIRMED", Reportable: true, Rule: "canary_marker_match"}
}
func clean(id string) permcoverage.Executed {
	return permcoverage.Executed{RowID: id, Verdict: "NOT_CONFIRMED"}
}

func TestConfirmedFlapEndpointsNetZero(t *testing.T) {
	// confirmed -> clean -> confirmed: endpoints identical,
	// a two-snapshot diff sees nothing; trend must flap.
	a := snap(t, conf("r2"))
	b := snap(t, clean("r2"))
	c := snap(t, conf("r2"))
	tr, err := Build([]permcoverage.Report{a, b, c}, Options{FailOnFlap: true})
	if err != nil {
		t.Fatal(err)
	}
	if tr.ConfirmedFlaps != 1 || tr.FlappingRows != 1 || !tr.Gate.Tripped {
		t.Fatalf("flap missed: %+v", tr)
	}
	if tr.StateChangingEverConfirmed != 1 || tr.StateChangingFinalConfirmed != 1 {
		t.Fatalf("state-changing counts: %+v", tr)
	}
	if !strings.Contains(RenderText(tr), "FLAPPING ROWS (1)") {
		t.Fatal("render missing flap")
	}
}
func TestCoverageSawtoothAndDropGate(t *testing.T) {
	a := snap(t, clean("r1"), clean("r2"), clean("r3"))
	b := snap(t, clean("r1"))
	c := snap(t, clean("r1"), clean("r2"), clean("r3"), clean("r4"))
	tr, err := Build([]permcoverage.Report{a, b, c}, Options{FailOnCoverageDrop: true})
	if err != nil {
		t.Fatal(err)
	}
	if !tr.Sawtooth || tr.CoverageDrops != 1 || tr.LargestDrop != 50 || !tr.Gate.Tripped {
		t.Fatalf("sawtooth: %+v", tr)
	}
	if tr.CoverageFlaps == 0 {
		t.Fatal("coverage flap missed")
	}
}
func TestSteadyImprovementNoFlap(t *testing.T) {
	a := snap(t, conf("r1"))
	b := snap(t, clean("r1"), clean("r2"))
	c := snap(t, clean("r1"), clean("r2"), clean("r3"))
	tr, err := Build([]permcoverage.Report{a, b, c}, Options{FailOnFlap: true, FailOnFinalConfirmed: true, MinFinalSet: true, MinFinalCoverage: 50})
	if err != nil {
		t.Fatal(err)
	}
	if tr.FlappingRows != 0 || tr.Gate.Tripped || tr.FinalCoverage != 75 {
		t.Fatalf("steady: %+v gate=%+v", tr, tr.Gate)
	}
}
func TestTooFewAndTooMany(t *testing.T) {
	a := snap(t)
	if _, err := Build([]permcoverage.Report{a, a}, Options{}); err == nil {
		t.Fatal("2 snapshots accepted")
	}
	many := make([]permcoverage.Report, MaxSnapshots+1)
	for i := range many {
		many[i] = a
	}
	if _, err := Build(many, Options{}); err == nil {
		t.Fatal("too many accepted")
	}
	if _, err := Build([]permcoverage.Report{a, a, a}, Options{MinFinalSet: true, MinFinalCoverage: 101}); err == nil {
		t.Fatal("bad percent accepted")
	}
}
func TestParseRoundTripAndHandEditRefused(t *testing.T) {
	tr, err := Build([]permcoverage.Report{snap(t, conf("r1")), snap(t, clean("r1")), snap(t, conf("r1"))}, Options{FailOnFlap: true})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(tr)
	if _, err := ParseTrend(raw); err != nil {
		t.Fatal(err)
	}
	tr.FlappingRows = 0
	raw, _ = json.Marshal(tr)
	if _, err := ParseTrend(raw); err == nil {
		t.Fatal("hand-edited flap count accepted")
	}
	if _, err := ParseTrend([]byte(`{"schema_version":1,"token":"x"}`)); err == nil || strings.Contains(err.Error(), `"x"`) {
		t.Fatalf("credential field handling: %v", err)
	}
}
func TestAbsentRowHistory(t *testing.T) {
	// Plan shrinks then regrows: absent is recorded, not fixed.
	a := snap(t, conf("r1"))
	small := testPlan()
	small.Rows = small.Rows[1:]
	small.Summary.Rows = len(small.Rows)
	b, err := permcoverage.Account(small, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := snap(t, conf("r1"))
	tr, err := Build([]permcoverage.Report{a, b, c}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, h := range tr.Histories {
		if h.RowID == "r1" && strings.Join(h.States, ",") == "confirmed,absent,confirmed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("absent history missing: %+v", tr.Histories)
	}
}
func FuzzParseTrend(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, raw []byte) { _, _ = ParseTrend(raw) })
}

func TestParseTrendAdversarial(t *testing.T) {
	tr, err := Build([]permcoverage.Report{snap(t, conf("r1")), snap(t, clean("r1")), snap(t, conf("r1"))}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(tr)
	dup := strings.Replace(string(raw), `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1)
	if _, err := ParseTrend([]byte(dup)); err == nil {
		t.Fatal("duplicate key accepted")
	}
	bad := tr
	bad.Sawtooth = !bad.Sawtooth
	raw, _ = json.Marshal(bad)
	if _, err := ParseTrend(raw); err == nil {
		t.Fatal("hand-edited sawtooth accepted")
	}
	bad = tr
	bad.Histories = append(append([]RowHistory{}, tr.Histories...), tr.Histories[0])
	raw, _ = json.Marshal(bad)
	if _, err := ParseTrend(raw); err == nil {
		t.Fatal("duplicate history accepted")
	}
	bad = tr
	hs := append([]RowHistory{}, tr.Histories...)
	hs[0].States = append([]string{}, hs[0].States...)
	hs[0].States[0] = "pwned"
	bad.Histories = hs
	raw, _ = json.Marshal(bad)
	if _, err := ParseTrend(raw); err == nil {
		t.Fatal("unknown state accepted")
	}
}

func BenchmarkBuildTrend(b *testing.B) {
	mk := func(recs ...permcoverage.Executed) permcoverage.Report {
		rep, err := permcoverage.Account(testPlan(), recs)
		if err != nil {
			b.Fatal(err)
		}
		return rep
	}
	reports := []permcoverage.Report{mk(conf("r1")), mk(clean("r1"), clean("r2")), mk(conf("r1"), clean("r2"), clean("r3"))}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Build(reports, Options{FailOnFlap: true}); err != nil {
			b.Fatal(err)
		}
	}
}
