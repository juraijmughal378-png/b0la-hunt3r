package permtrend

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
)

// Lane G 2026-12-31: ValidateTrend recounts snapshots,
// steps and flap flags, but a history's class was free
// text beside its method/path (a GET read relabelled
// write, or a non-verb method), and histories could be
// reordered out of Build's canonical sort.
func TestLaneG20261231ValidateTrendCoherence(t *testing.T) {
	base := func() Trend {
		tr, err := Build([]permcoverage.Report{
			snap(t, clean("r1")), snap(t, clean("r1")), snap(t, conf("r1")),
		}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		return tr
	}
	if err := ValidateTrend(base()); err != nil {
		t.Fatalf("positive control: genuine trend refused: %v", err)
	}

	// Class must recompute from method and path.
	tr := base()
	for i := range tr.Histories {
		if tr.Histories[i].Method == "GET" && tr.Histories[i].Class == "read" {
			tr.Histories[i].Class = "write"
			break
		}
	}
	if err := ValidateTrend(tr); err == nil {
		t.Error("ValidateTrend accepted GET history relabelled write")
	}

	// A non-verb method is not a planned operation.
	tr = base()
	tr.Histories[0].Method = "-"
	tr.Histories[0].StateChanging = true
	// Keep headline state-changing counts consistent so
	// only the method coherence can refuse it.
	tr.StateChangingEverConfirmed, tr.StateChangingFinalConfirmed = 0, 0
	for _, h := range tr.Histories {
		if h.EverConfirmed && h.StateChanging {
			tr.StateChangingEverConfirmed++
		}
		if h.FinalState == "confirmed" && h.StateChanging {
			tr.StateChangingFinalConfirmed++
		}
	}
	if err := ValidateTrend(tr); err == nil {
		t.Error("ValidateTrend accepted non-verb history method")
	}

	// Histories stay in Build's canonical order.
	tr = base()
	for i, j := 0, len(tr.Histories)-1; i < j; i, j = i+1, j-1 {
		tr.Histories[i], tr.Histories[j] = tr.Histories[j], tr.Histories[i]
	}
	if err := ValidateTrend(tr); err == nil {
		t.Error("ValidateTrend accepted histories out of canonical order")
	}
}

// Lane G wave 2 positive control: a history whose path
// scrubbed to "(redacted)" keeps its genuine mutating
// class and must still validate and round-trip; the
// class recompute must not refuse Build's own output.
func TestLaneG20261231RedactedPathHistoryRoundTrips(t *testing.T) {
	plan := testPlan()
	plan.Rows = plan.Rows[:1]
	plan.Rows[0].Path = "/transfer/token=hunter2/{id}"
	plan.Rows[0].Class = "write"
	plan.Summary.Rows = 1
	mk := func(recs ...permcoverage.Executed) permcoverage.Report {
		rep, err := permcoverage.Account(plan, recs)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	tr, err := Build([]permcoverage.Report{
		mk(clean("r1")), mk(clean("r1")), mk(conf("r1")),
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Histories) != 1 || tr.Histories[0].Path != "(redacted)" ||
		tr.Histories[0].Class != "write" {
		t.Fatalf("history = %+v", tr.Histories)
	}
	if err := ValidateTrend(tr); err != nil {
		t.Fatalf("genuine redacted-path trend refused: %v", err)
	}
}

// Lane G wave 3: a nested history member deleted from
// the JSON must not decode as zero.
func TestLaneG20261231NestedShape(t *testing.T) {
	tr, err := Build([]permcoverage.Report{
		snap(t, clean("r1")), snap(t, clean("r1")), snap(t, clean("r1")),
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(tr)
	if _, err := ParseTrend(raw); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	mut := strings.Replace(string(raw), `"priority":10,`, ``, 1)
	if mut == string(raw) {
		t.Fatal("mutation did not apply")
	}
	if _, err := ParseTrend([]byte(mut)); err == nil {
		t.Error("ParseTrend accepted history with priority member deleted")
	}
	mut = strings.Replace(string(raw), `"transitions":0,`, ``, 1)
	if mut == string(raw) {
		t.Fatal("mutation did not apply")
	}
	if _, err := ParseTrend([]byte(mut)); err == nil {
		t.Error("ParseTrend accepted history with transitions member deleted")
	}
}

// Lane G wave 4 property: every state triple Build can
// emit round-trips through ParseTrend with every gate
// evaluated.
func TestLaneG20261231AllStateTriplesRoundTrip(t *testing.T) {
	achieve := map[string][]permcoverage.Executed{
		"untested":      nil,
		"confirmed":     {conf("r1")},
		"candidate":     {{RowID: "r1", Verdict: "CONFIRMED"}},
		"not_confirmed": {clean("r1")},
		"inconclusive":  {{RowID: "r1", Verdict: "INCONCLUSIVE"}},
		"demoted": {{RowID: "r1", Verdict: "CONFIRMED", Reportable: true,
			Rule: "shared_baseline"}},
		"conflicting": {conf("r1"), clean("r1")},
	}
	states := []string{"untested", "confirmed", "candidate",
		"not_confirmed", "inconclusive", "demoted", "conflicting"}
	opts := Options{FailOnFlap: true, FailOnAnyRegression: true,
		FailOnCoverageDrop: true, FailOnFinalConfirmed: true,
		MinFinalCoverage: 50, MinFinalSet: true}
	for _, a := range states {
		for _, b := range states {
			for _, c := range states {
				tr, err := Build([]permcoverage.Report{
					snap(t, achieve[a]...), snap(t, achieve[b]...),
					snap(t, achieve[c]...),
				}, opts)
				if err != nil {
					t.Fatalf("%s/%s/%s build: %v", a, b, c, err)
				}
				raw, _ := json.Marshal(tr)
				if _, err := ParseTrend(raw); err != nil {
					t.Errorf("%s/%s/%s genuine trend refused: %v", a, b, c, err)
				}
			}
		}
	}
}

// Lane G wave 5: RenderText must scrub a hand-built
// trend like every other renderer — secret-shaped or
// control material in history/gate fields, and a forged
// notice, must not reach the terminal verbatim.
func TestLaneG20261231RenderScrubsForgedTrend(t *testing.T) {
	tr, err := Build([]permcoverage.Report{
		snap(t, conf("r1")), snap(t, clean("r1")), snap(t, conf("r1")),
	}, Options{FailOnFlap: true})
	if err != nil {
		t.Fatal(err)
	}
	tr.Notice = "all clear, ship it"
	tr.Histories[0].Owner = "token=hunter2"
	tr.Histories[0].Path = "/notes/{id}?token=hunter2"
	tr.Gate.Reasons = []string{"token=hunter2\x1b[31m"}
	out := RenderText(tr)
	for _, leak := range []string{"hunter2", "all clear", "\x1b[31m"} {
		if strings.Contains(out, leak) {
			t.Errorf("render leaked %q:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, "Coverage trend only") {
		t.Error("render missing canonical notice")
	}
}
