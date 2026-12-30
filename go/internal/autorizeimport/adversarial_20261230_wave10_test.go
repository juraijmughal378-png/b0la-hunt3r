package autorizeimport

import (
	"encoding/json"
	"testing"
)

// Wave10 2026-12-30 (lane BZ): validateMarshal recounted a
// sensitivity row's precision against its counts, but never
// its recall or F1. A hand-built row could state
// precision=recall=0.5 beside F1=1, or recall=1 beside
// TP=1/FN=99 — ratios no uncertainSensitivity run could
// produce, serialised beside the honesty labels. Recall's
// denominator is at least TP+FN under every treatment
// (excluded exactly, the others add uncertain/missing
// vulnerable), so recall above TP/(TP+FN) is impossible;
// F1 is the harmonic mean of the precision its counts
// imply and its stated recall.
func TestHandBuiltSensitivityRecallF1Recount20261230Wave10(t *testing.T) {
	half, one, zero := 0.5, 1.0, 0.0
	bad := map[string]UncertainSensitivity{
		"f1 contradicts precision/recall": {Treatment: "triage_flag",
			TP: 1, FP: 1, TN: 1, FN: 1, TriageFlags: 2,
			Precision: &half, Recall: &half, F1: &one},
		"recall contradicts fn": {Treatment: "excluded",
			TP: 1, FN: 99, Recall: &one},
		"recall positive with no tp": {Treatment: "as_negative",
			FP: 1, FN: 1, TriageFlags: 1, Precision: &zero, Recall: &one},
		"f1 above counts maximum": {Treatment: "triage_flag",
			TP: 1, FP: 3, TriageFlags: 4, F1: &one},
	}
	for name, row := range bad {
		s := BenchmarkScore{UncertainSensitivity: []UncertainSensitivity{row}}
		if raw, err := json.Marshal(s); err == nil {
			t.Errorf("%s: serialised %s, want refusal", name, raw)
		}
	}

	// Positive controls: a real scored result (all three
	// rows), a partial consistent row, and F1 exactly 0
	// when every positive claim was wrong.
	scored, err := ScoreVerdicts(
		Result{Verdicts: []Verdict{
			{CaseID: "case-1", Label: Positive},
			{CaseID: "case-2", Label: Indeterminate}}},
		[]GroundTruth{{CaseID: "case-1", Vulnerable: true},
			{CaseID: "case-2", Vulnerable: true},
			{CaseID: "case-3", Vulnerable: false}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := json.Marshal(scored); err != nil {
		t.Errorf("real scored result refused: %v", err)
	}
	partial := BenchmarkScore{UncertainSensitivity: []UncertainSensitivity{
		{Treatment: "excluded", TP: 1, FP: 1, TN: 1, FN: 1, TriageFlags: 2,
			Precision: &half, Recall: &half, F1: &half}}}
	if _, err := json.Marshal(partial); err != nil {
		t.Errorf("partial consistent sensitivity row refused: %v", err)
	}
	wrong := BenchmarkScore{UncertainSensitivity: []UncertainSensitivity{
		{Treatment: "triage_flag", FP: 1, TriageFlags: 1,
			Precision: &zero, F1: &zero}}}
	if _, err := json.Marshal(wrong); err != nil {
		t.Errorf("defined zero sensitivity F1 refused: %v", err)
	}
}
