package autorizeimport

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// Lane Y second pass (2026-12-29): a hand-built score with
// MaxInt counts overflowed Markdown denominators to
// negative figures and sensitivity triage flags, duplicate
// missing/extra IDs listed twice, and MarshalJSON emitted
// impossible counts/ratios beside the honesty labels.
func TestHandBuiltScoreOverflowAndDuplicates20261229b(t *testing.T) {
	maxInt := math.MaxInt
	s := BenchmarkScore{}
	s.TP, s.FP, s.Total, s.Vulnerable, s.Matched = maxInt, 1, maxInt, maxInt, maxInt
	s.Missing, s.Extra = 2, 2
	s.MissingIDs = []string{"case-a", "case-a", "case-b"}
	s.ExtraIDs = []string{"case-x", "case-x"}
	md := s.Markdown()
	if strings.Contains(md, "/-") || strings.Contains(md, "9223372036854775807") {
		t.Errorf("overflowed/impossible counts rendered:\n%s", md)
	}
	if strings.Count(md, "case-a") != 1 || strings.Count(md, "case-x") != 1 {
		t.Errorf("duplicate IDs listed twice:\n%s", md)
	}

	over := 2.5
	bad := BenchmarkScore{}
	bad.TP = -1
	if _, err := json.Marshal(bad); err == nil {
		t.Error("negative TP marshalled")
	}
	bad.TP, bad.Precision = 1, &over
	if _, err := json.Marshal(bad); err == nil {
		t.Error("precision 2.5 marshalled")
	}
	bad.Precision = nil
	bad.MissingIDs = []string{"case-a", "case-a"}
	if _, err := json.Marshal(bad); err == nil {
		t.Error("duplicate missing IDs marshalled")
	}

	// Control: a scored result still renders and marshals.
	sc, err := ScoreVerdicts(
		Result{Verdicts: []Verdict{{CaseID: "c1", Label: Positive}}},
		[]GroundTruth{{CaseID: "c1", Vulnerable: true}, {CaseID: "c2", Vulnerable: false}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sc.Markdown(), "case") && !strings.Contains(sc.Markdown(), "c2") {
		t.Errorf("control markdown lost missing ID:\n%s", sc.Markdown())
	}
	if _, err := json.Marshal(sc); err != nil {
		t.Errorf("control score no longer marshals: %v", err)
	}
}
