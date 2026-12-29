package benchmanifest

import (
	"encoding/json"
	"testing"
)

// Fourth pass 2026-12-29d: MarshalJSON checked ratios
// against counts but serialised a Wilson interval that
// excludes the ratio it intervals, an F1 contradicting
// the counts with precision/recall omitted, and a
// flags-per-TP contradicting flags/TP beside it.
func TestHandBuiltIntervalAndFlagsConsistency20261229d(t *testing.T) {
	one, half, tiny := 1.0, 0.5, 0.001
	for name, s := range map[string]Score{
		"precision interval excludes precision": {
			TP: 1, FP: 1, Precision: &half,
			PrecisionWilson95: &Interval{Low: 0.99, High: 1}},
		"recall interval excludes counts": {
			TP: 0, FN: 10,
			RecallWilson95: &Interval{Low: 0.99, High: 1}},
		"f1 contradicts counts alone": {TP: 0, FP: 10, FN: 10, F1: &one},
		"flags per tp contradicts flags": {
			TP: 1, FP: 9, Flags: 10, FlagsPerTP: &tiny},
		"flags per tp with no tp": {FP: 3, Flags: 3, FlagsPerTP: &one},
	} {
		if _, err := json.Marshal(s); err == nil {
			t.Errorf("%s marshalled: %+v", name, s)
		}
	}
	// Controls: consistent interval/flags and partials.
	ten := 10.0
	for _, s := range []Score{
		{}, {TP: 1},
		{TP: 1, FP: 1, FN: 1, Precision: &half, Recall: &half, F1: &half,
			PrecisionWilson95: wilson95(1, 2), RecallWilson95: wilson95(1, 2),
			Flags: 2, FlagsPerTP: &[]float64{2}[0]},
		{TP: 1, FP: 9, Flags: 10, FlagsPerTP: &ten},
	} {
		if _, err := json.Marshal(s); err != nil {
			t.Errorf("control %+v refused: %v", s, err)
		}
	}
}
