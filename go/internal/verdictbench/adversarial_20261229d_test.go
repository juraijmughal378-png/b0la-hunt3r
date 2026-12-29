package verdictbench

import (
	"strings"
	"testing"
)

// Fourth pass 2026-12-29d: Text bounded counts by the
// corpus but printed ratios contradicting those counts
// (precision 1.000 beside TP 0 / FP 2, flags/TP beside
// TP 0), and duplicate sensitivity rows spelled with a
// case fold or padding printed twice.
func TestHandBuiltReportRatioConsistency20261229d(t *testing.T) {
	one := 1.0
	r := Report{
		CorpusSize: 2, VulnerableCount: 1, Iterations: 1,
		Cases: []CaseResult{
			{ID: "a-case", Vulnerable: true},
			{ID: "b-case", Vulnerable: false},
		},
		Similarity: Metrics{FalsePositives: 2, FalseNegatives: 1,
			Precision: &one, Recall: &one, F1: &one, FlagsPerTP: &one},
		Sensitivity: []SensitivityRow{
			{Label: "dup-row", Metrics: Metrics{TruePositives: 1}},
			{Label: " DUP-ROW ", Metrics: Metrics{TruePositives: 1}},
		},
	}
	text := r.Text()
	if strings.Contains(text, "similarity baseline: TP 0, FP 2, FN 1, TN 0, indeterminate 0, precision 1.000") ||
		strings.Contains(text, "recall 1.000") ||
		strings.Contains(text, "F1 1.000") ||
		strings.Contains(text, "flags/TP 1.000") {
		t.Errorf("ratios contradicting counts rendered:\n%s", text)
	}
	if strings.Count(strings.ToLower(text), "dup-row:") != 1 {
		t.Errorf("folded duplicate sensitivity row printed twice:\n%s", text)
	}
	// Control: consistent ratios render unchanged.
	half := 0.5
	r.Similarity = Metrics{TruePositives: 1, FalsePositives: 1,
		Precision: &half, Recall: &one, F1: &[]float64{2.0 / 3}[0],
		FlagsPerTP: &[]float64{2}[0]}
	r.Sensitivity = nil
	text = r.Text()
	if !strings.Contains(text, "precision 0.500") ||
		!strings.Contains(text, "flags/TP 2.000") {
		t.Errorf("control ratios changed:\n%s", text)
	}
}
