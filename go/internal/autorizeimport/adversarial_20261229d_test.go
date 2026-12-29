package autorizeimport

import (
	"encoding/json"
	"testing"
)

// Fourth pass 2026-12-29d: MarshalJSON refused duplicate
// rows and impossible ranges but serialised ratios
// contradicting the counts beside them (the benchmanifest
// 2026-12-29c rule), and duplicate class/treatment rows
// spelled with a separator or case fold the ground-truth
// validator already refuses.
func TestHandBuiltRatioConsistencyAndFoldedDuplicates20261229d(t *testing.T) {
	one, half := 1.0, 0.5
	bad := map[string]BenchmarkScore{}
	s := BenchmarkScore{}
	s.FP = 10
	s.Precision = &one
	bad["precision contradicts counts"] = s
	s = BenchmarkScore{}
	s.Vulnerable = 10
	s.Recall = &one
	bad["recall contradicts counts"] = s
	s = BenchmarkScore{}
	s.TP, s.FP, s.FN, s.Vulnerable = 1, 1, 1, 2
	s.Precision, s.Recall, s.F1 = &half, &half, &one
	bad["f1 contradicts p/r"] = s
	s = BenchmarkScore{}
	s.Matched, s.Total = 1, 10
	s.Coverage = &one
	bad["coverage contradicts counts"] = s
	s = BenchmarkScore{ByClass: []ClassScore{{Class: "read-object"}, {Class: "read_object"}}}
	bad["separator-folded duplicate class"] = s
	s = BenchmarkScore{UncertainSensitivity: []UncertainSensitivity{
		{Treatment: "excluded"}, {Treatment: "Excluded"}}}
	bad["case-folded duplicate treatment"] = s
	s = BenchmarkScore{UncertainSensitivity: []UncertainSensitivity{
		{Treatment: "excluded", FP: 10, Precision: &one}}}
	bad["sensitivity precision contradicts counts"] = s
	for name, score := range bad {
		if _, err := json.Marshal(score); err == nil {
			t.Errorf("%s marshalled", name)
		}
	}
	// Controls: partial and consistent scores marshal.
	for _, score := range []BenchmarkScore{{}, {ByClass: []ClassScore{{Class: "read"}}}} {
		if _, err := json.Marshal(score); err != nil {
			t.Errorf("control %+v refused: %v", score, err)
		}
	}
	sc, err := ScoreVerdicts(
		Result{Verdicts: []Verdict{{CaseID: "c1", Label: Positive}}},
		[]GroundTruth{{CaseID: "c1", Vulnerable: true}, {CaseID: "c2", Vulnerable: false}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := json.Marshal(sc); err != nil {
		t.Errorf("scored control no longer marshals: %v", err)
	}
}
