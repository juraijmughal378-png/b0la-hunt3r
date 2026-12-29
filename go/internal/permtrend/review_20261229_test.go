package permtrend

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
)

// Review 2026-12-29 (lane E): ValidateTrend only bounded
// step counts by the history count, so a hand-edited
// trend could erase a step's regressions/new-confirmed
// (false pass) or invent regressions on a steady trend,
// as long as totals and gate reasons were edited to
// match. The histories themselves bound these counts.
func TestStepCountsRecountedFromHistories(t *testing.T) {
	// Genuine: r1 confirmed appears in snapshot 2.
	tr, err := Build([]permcoverage.Report{
		snap(t, clean("r1")), snap(t, conf("r1")), snap(t, conf("r1")),
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if tr.Steps[0].Regressions != 1 || tr.Steps[0].NewConfirmed != 1 {
		t.Fatalf("genuine step: %+v", tr.Steps[0])
	}
	raw, _ := json.Marshal(tr)
	if _, err := ParseTrend(raw); err != nil {
		t.Fatalf("positive control refused: %v", err)
	}
	// Erased regression: same histories, step counts zeroed.
	erased := tr
	erased.Steps = append([]Step(nil), tr.Steps...)
	erased.Steps[0].Regressions = 0
	erased.Steps[0].NewConfirmed = 0
	erased.TotalRegressions = 0
	erased.TotalNewConfirmed = 0
	raw, _ = json.Marshal(erased)
	if _, err := ParseTrend(raw); err == nil {
		t.Fatal("erased step regression/new-confirmed accepted")
	}

	// Invented regression on a steady clean trend.
	steady, err := Build([]permcoverage.Report{
		snap(t, clean("r1")), snap(t, clean("r1")), snap(t, clean("r1")),
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(steady)
	if _, err := ParseTrend(raw); err != nil {
		t.Fatalf("steady positive control refused: %v", err)
	}
	steady.Steps[0].Regressions = 1
	steady.TotalRegressions = 1
	raw, _ = json.Marshal(steady)
	if _, err := ParseTrend(raw); err == nil {
		t.Fatal("invented step regression accepted")
	}
	// Invented improvement / drift / ambiguous likewise.
	for _, mutate := range []func(*Trend){
		func(x *Trend) { x.Steps[0].Improvements = 1; x.TotalImprovements = 1 },
		// Each matched row carries exactly one change kind:
		// ambiguous+drift together cannot exceed the rows.
		func(x *Trend) { x.Steps[0].Ambiguous = 3; x.Steps[0].Drift = 2 },
		func(x *Trend) { x.Steps[0].NewConfirmed = 1; x.TotalNewConfirmed = 1 },
	} {
		cp, err := Build([]permcoverage.Report{
			snap(t, clean("r1")), snap(t, clean("r1")), snap(t, clean("r1")),
		}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		mutate(&cp)
		raw, _ = json.Marshal(cp)
		if _, err := ParseTrend(raw); err == nil {
			t.Fatalf("invented step count accepted: %+v", cp.Steps[0])
		}
	}
}

// ParseTrend lacked the shape/UTF-8/duplicate-fold
// hardening permcoverage/permdiff already have: a deleted
// gate member decoded as not-evaluated, case-variant keys
// were accepted, invalid UTF-8 was coerced, and a
// long-s duplicate key slipped the duplicate scan.
func TestParseTrendShapeHardening(t *testing.T) {
	tr, err := Build([]permcoverage.Report{
		snap(t, clean("r1")), snap(t, clean("r1")), snap(t, clean("r1")),
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(tr)
	if _, err := ParseTrend(raw); err != nil {
		t.Fatalf("positive control refused: %v", err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "gate")
	edited, _ := json.Marshal(doc)
	if _, err := ParseTrend(edited); err == nil {
		t.Fatal("trend with deleted gate member accepted")
	}
	// Case-variant top-level key.
	variant := []byte(strings.Replace(string(raw), `"snapshots"`, `"Snapshots"`, 1))
	if _, err := ParseTrend(variant); err == nil {
		t.Fatal("case-variant snapshots key accepted")
	}
	// Invalid UTF-8 inside a string.
	bad := append([]byte(nil), raw...)
	i := strings.Index(string(bad), "/api/notes")
	bad[i+1] = 0xff
	if _, err := ParseTrend(bad); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
	// Long-s duplicate of snapshots (json folds ſ to s).
	dup := []byte(strings.Replace(string(raw), `"steps"`,
		`"ſnapshots":`+string(doc["snapshots"])+`,"steps"`, 1))
	if _, err := ParseTrend(dup); err == nil {
		t.Fatal("long-s duplicate key accepted")
	}
}
