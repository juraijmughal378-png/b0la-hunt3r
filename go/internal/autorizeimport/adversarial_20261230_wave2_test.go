package autorizeimport

import (
	"encoding/json"
	"testing"
)

// Wave2 2026-12-30 (lane L): the 2026-12-29d ratio-vs-counts
// check skipped every ratio whose denominator was zero, so a
// hand-built score could state precision/recall/F1 = 1 (and a
// Wilson interval) for a denominator of 0 — metrics metricsFor
// leaves nil exactly there, because undefined must serialise
// as null, never as a perfect score. Sensitivity triage flags
// could likewise exceed the flags its own counts allow.
func TestHandBuiltUndefinedMetricsRefused20261230Wave2(t *testing.T) {
	one, zero := 1.0, 0.0
	iv := &Interval{Low: 0.9, High: 1}
	bad := map[string]BenchmarkScore{}
	mk := func(mut func(*BenchmarkScore)) BenchmarkScore {
		var s BenchmarkScore
		s.TN, s.Total, s.Safe, s.Matched = 1, 1, 1, 1
		mut(&s)
		return s
	}
	bad["precision with no positive claims"] = mk(func(s *BenchmarkScore) { s.Precision = &one })
	bad["recall with no vulnerable cases"] = mk(func(s *BenchmarkScore) { s.Recall = &one })
	bad["decided recall with no decided vulnerable"] = mk(func(s *BenchmarkScore) { s.DecidedRecall = &one })
	bad["f1 with no positive claims"] = mk(func(s *BenchmarkScore) { s.F1 = &one })
	bad["precision interval with no positive claims"] = mk(func(s *BenchmarkScore) { s.PrecisionWilson95 = iv })
	bad["recall interval with no vulnerable cases"] = mk(func(s *BenchmarkScore) { s.RecallWilson95 = iv })
	bad["uncertain rate with nothing matched"] = mk(func(s *BenchmarkScore) {
		s.Matched, s.UncertainRate = 0, &zero
	})
	bad["coverage with no total"] = mk(func(s *BenchmarkScore) {
		s.Total, s.Matched, s.Coverage = 0, 0, &one
	})
	bad["specificity with no decided safe"] = mk(func(s *BenchmarkScore) {
		s.TN, s.Specificity = 0, &one
	})
	bad["accuracy with nothing decided"] = mk(func(s *BenchmarkScore) {
		s.TN, s.AccuracyDecided = 0, &one
	})
	bad["per-class precision with no positive claims"] = mk(func(s *BenchmarkScore) {
		cs := ClassScore{Class: "read-bola"}
		cs.TN, cs.Total, cs.Safe, cs.Matched = 1, 1, 1, 1
		cs.Precision = &one
		s.ByClass = []ClassScore{cs}
	})
	bad["sensitivity precision with no positive claims"] = mk(func(s *BenchmarkScore) {
		s.UncertainSensitivity = []UncertainSensitivity{
			{Treatment: "triage_flag", TN: 1, Precision: &one}}
	})
	bad["sensitivity f1 with no positive claims"] = mk(func(s *BenchmarkScore) {
		s.UncertainSensitivity = []UncertainSensitivity{
			{Treatment: "triage_flag", TN: 1, F1: &one}}
	})
	bad["sensitivity triage flags exceed counts"] = mk(func(s *BenchmarkScore) {
		s.UncertainSensitivity = []UncertainSensitivity{
			{Treatment: "triage_flag", TP: 1, TriageFlags: 99}}
	})
	for name, s := range bad {
		if raw, err := json.Marshal(s); err == nil {
			t.Errorf("%s: serialised %s, want refusal", name, raw)
		}
	}

	// Positive controls: a real scored result, a partial score
	// with undefined metrics left nil, and F1 exactly 0 when
	// every positive claim was wrong (defined, not undefined).
	scored, err := ScoreVerdicts(
		Result{Verdicts: []Verdict{{CaseID: "case-1", Label: Positive}}},
		[]GroundTruth{{CaseID: "case-1", Vulnerable: true},
			{CaseID: "case-2", Vulnerable: false}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := json.Marshal(scored); err != nil {
		t.Errorf("real scored result refused: %v", err)
	}
	partial := mk(func(s *BenchmarkScore) {})
	if _, err := json.Marshal(partial); err != nil {
		t.Errorf("partial score with nil undefined metrics refused: %v", err)
	}
	wrong := mk(func(s *BenchmarkScore) {
		s.FP, s.Precision, s.F1 = 1, &zero, &zero
	})
	if _, err := json.Marshal(wrong); err != nil {
		t.Errorf("defined zero precision/F1 refused: %v", err)
	}
}
