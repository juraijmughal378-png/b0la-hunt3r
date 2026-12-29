package benchmanifest

import (
	"encoding/json"
	"testing"
)

// Third pass 2026-12-29c: MarshalJSON refused impossible
// counts/ratios but serialised ratios contradicting the
// counts beside them (precision 1 with TP 0 / FP 10).
func TestHandBuiltScoreRatioConsistency20261229c(t *testing.T) {
	one, half := 1.0, 0.5
	for name, s := range map[string]Score{
		"precision contradicts counts": {TP: 0, FP: 10, Precision: &one},
		"recall contradicts counts":    {TP: 0, FN: 10, Recall: &one},
		"f1 contradicts p/r":           {TP: 1, FP: 1, FN: 1, Precision: &half, Recall: &half, F1: &one},
	} {
		if _, err := json.Marshal(s); err == nil {
			t.Errorf("%s marshalled: %+v", name, s)
		}
	}
	// Controls: partial scores and consistent ratios marshal.
	for _, s := range []Score{
		{}, {TP: 1},
		{TP: 1, FP: 1, FN: 1, Precision: &half, Recall: &half, F1: &half},
	} {
		if _, err := json.Marshal(s); err != nil {
			t.Errorf("control %+v refused: %v", s, err)
		}
	}
}
