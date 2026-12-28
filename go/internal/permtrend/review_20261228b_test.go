package permtrend

// Review 2026-12-28b second pass (wave AR): ValidateTrend
// recounted snapshots and histories separately but never
// against each other, so a hand-edited trend could erase
// a snapshot's confirmed count, double its planned rows
// at the same coverage, flip complete, invent added /
// removed rows, carry negative or impossible step counts,
// append an all-absent history, use non-canonical or
// unscrubbed (secret / newline) identity fields, repeat a
// gate, or invent a gate reason — and ParseTrend, the
// gate in front of the client report, accepted it all.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
)

func trend28b(t *testing.T) Trend {
	t.Helper()
	tr, err := Build([]permcoverage.Report{
		snap(t, conf("r1")), snap(t, clean("r1")), snap(t, conf("r1")),
	}, Options{FailOnFlap: true})
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func TestReview20261228bTrendCrossChecksRefused(t *testing.T) {
	cases := map[string]func(*Trend){
		"snapshot confirmed erased beside confirmed history": func(tr *Trend) {
			tr.Snapshots[0].Confirmed = 0
		},
		"snapshot candidate invented beside histories": func(tr *Trend) {
			tr.Snapshots[1].Candidate = 1
		},
		"snapshot planned doubled at same coverage": func(tr *Trend) {
			tr.Snapshots[1].Planned, tr.Snapshots[1].Executed, tr.Snapshots[1].Untested = 8, 2, 6
		},
		"complete flipped beside untested rows": func(tr *Trend) {
			tr.Snapshots[0].Complete = true
		},
		"unknown executions over bound": func(tr *Trend) {
			tr.Snapshots[0].Unknown = 100001
		},
		"negative ambiguous and drift step counts": func(tr *Trend) {
			tr.Steps[0].Ambiguous, tr.Steps[0].Drift = -1, -1
		},
		"negative regressions and new confirmed with matching totals": func(tr *Trend) {
			tr.Steps[1].Regressions, tr.TotalRegressions = -1, -1
			tr.Steps[1].NewConfirmed, tr.TotalNewConfirmed = -1, -1
		},
		"invented added and removed rows": func(tr *Trend) {
			tr.Steps[0].Added, tr.Steps[0].Removed = 1, 1
		},
		"step improvements exceed histories": func(tr *Trend) {
			tr.Steps[0].Improvements, tr.TotalImprovements = 5, 5
		},
		"all-absent history": func(tr *Trend) {
			tr.Histories = append(tr.Histories, RowHistory{
				RowID: "ghost", Method: "GET", Path: "/api/ghost/{id}",
				Owner: "alice", AccessedAs: "bob", Class: "read",
				Relation: "equal_privilege", Tier: "P3", Priority: 10,
				States:     []string{"absent", "absent", "absent"},
				FinalState: "absent",
			})
		},
		"non-canonical class": func(tr *Trend) {
			tr.Histories[0].Class = "Delete"
		},
		"priority over bound": func(tr *Trend) {
			tr.Histories[0].Priority = 1001
		},
		"lowercase method": func(tr *Trend) {
			tr.Histories[0].Method = "get"
		},
		"owner equals accessed-as": func(tr *Trend) {
			tr.Histories[0].Owner = tr.Histories[0].AccessedAs
		},
		"unscrubbed secret query in path": func(tr *Trend) {
			tr.Histories[0].Path = "/api/notes/{id}?token=abc123"
		},
		"newline injection in path": func(tr *Trend) {
			tr.Histories[0].Path = "/api/notes/{id}\ngate: PASS"
		},
		"duplicate gate evaluated": func(tr *Trend) {
			tr.Gate.Evaluated = append(tr.Gate.Evaluated, "fail-on-flap")
		},
		"invented gate reason": func(tr *Trend) {
			tr.Gate.Reasons = []string{"all good, token=abc123"}
		},
		"gate reasons exceed evaluated gates": func(tr *Trend) {
			tr.Gate.Reasons = append(tr.Gate.Reasons, "1 flapping row(s) recorded")
		},
	}
	for name, mutate := range cases {
		bad := trend28b(t)
		// Deep-copy slices the mutations touch.
		bad.Snapshots = append([]Snapshot{}, bad.Snapshots...)
		bad.Steps = append([]Step{}, bad.Steps...)
		bad.Histories = append([]RowHistory{}, bad.Histories...)
		bad.Gate.Evaluated = append([]string{}, bad.Gate.Evaluated...)
		bad.Gate.Reasons = append([]string{}, bad.Gate.Reasons...)
		mutate(&bad)
		raw, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseTrend(raw); err == nil {
			t.Errorf("%s: ParseTrend accepted a hand-edited trend", name)
		} else if strings.Contains(err.Error(), "abc123") {
			t.Errorf("%s: error echoed the secret: %v", name, err)
		}
	}
}

func TestReview20261228bTrendPositiveControls(t *testing.T) {
	// Base flap trend round-trips.
	raw, _ := json.Marshal(trend28b(t))
	if _, err := ParseTrend(raw); err != nil {
		t.Fatalf("base trend refused: %v", err)
	}
	// Absent-row trend (plan shrinks, regrows) round-trips:
	// added/removed steps are real presence transitions.
	a := snap(t, conf("r1"))
	small := testPlan()
	small.Rows = small.Rows[1:]
	small.Summary.Rows = len(small.Rows)
	b, err := permcoverage.Account(small, nil)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := Build([]permcoverage.Report{a, b, snap(t, conf("r1"))}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(tr)
	if _, err := ParseTrend(raw); err != nil {
		t.Fatalf("absent-row trend refused: %v", err)
	}
	// Tripped min-final-coverage gate: the reason carries
	// the threshold, which validation must still accept
	// when it matches the final coverage.
	tr, err = Build([]permcoverage.Report{
		snap(t, conf("r1")),
		snap(t, clean("r1"), clean("r2")),
		snap(t, clean("r1"), clean("r2"), clean("r3")),
	}, Options{MinFinalSet: true, MinFinalCoverage: 90})
	if err != nil {
		t.Fatal(err)
	}
	if !tr.Gate.Tripped {
		t.Fatal("min-final gate should trip at 75% < 90%")
	}
	raw, _ = json.Marshal(tr)
	if _, err := ParseTrend(raw); err != nil {
		t.Fatalf("min-final tripped trend refused: %v", err)
	}
	// Secret-shaped owner/accessed-as both redact to the
	// same placeholder; that single history still
	// round-trips (redaction, not a self-pair).
	plan := testPlan()
	plan.Rows[0].Owner = "token=owner-secret"
	plan.Rows[0].AccessedAs = "token=accessed-secret"
	mk := func(recs ...permcoverage.Executed) permcoverage.Report {
		rep, err := permcoverage.Account(plan, recs)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	tr, err = Build([]permcoverage.Report{mk(conf("r1")), mk(clean("r1")), mk(conf("r1"))}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(tr)
	if strings.Contains(string(raw), "owner-secret") || strings.Contains(string(raw), "accessed-secret") {
		t.Fatal("secret identity leaked into trend JSON")
	}
	if _, err := ParseTrend(raw); err != nil {
		t.Fatalf("redacted-identity trend refused: %v", err)
	}
}

func TestReview20261228bBuildRefusesScrubCollision(t *testing.T) {
	// Two rows differing only in a secret query value scrub
	// to the same tuple; Build must refuse plainly instead
	// of emitting an artefact ParseTrend then rejects as a
	// duplicate tuple (or a reader misreads as one row).
	plan := testPlan()
	plan.Rows = plan.Rows[:2]
	plan.Rows[0].Path = "/api/notes/{id}?token=first-secret"
	plan.Rows[1].Method = "GET"
	plan.Rows[1].Class = "read"
	plan.Rows[1].Path = "/api/notes/{id}?token=second-secret"
	plan.Summary.Rows = len(plan.Rows)
	mk := func() permcoverage.Report {
		rep, err := permcoverage.Account(plan, nil)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	_, err := Build([]permcoverage.Report{mk(), mk(), mk()}, Options{})
	if err == nil {
		t.Fatal("Build emitted a trend whose histories collide after redaction")
	}
	if strings.Contains(err.Error(), "first-secret") || strings.Contains(err.Error(), "second-secret") {
		t.Fatalf("error echoed a secret: %v", err)
	}
}
