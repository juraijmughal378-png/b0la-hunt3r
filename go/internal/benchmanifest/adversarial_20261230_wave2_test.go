package benchmanifest

import (
	"encoding/json"
	"testing"
)

// Wave2 2026-12-30 (lane L): the 2026-12-29c/d ratio-vs-counts
// checks skipped zero denominators, so a hand-built Score could
// state precision/recall/F1 = 1 and Wilson intervals where
// ScoreExternal leaves them nil (undefined, JSON null), and
// Flags could exceed TP+FP+Indeterminate, the exact flag count
// ScoreExternal derives from those counts.
func TestHandBuiltUndefinedMetricsRefused20261230Wave2(t *testing.T) {
	one, zero, half, two, ninetynine := 1.0, 0.0, 0.5, 2.0, 99.0
	iv := &Interval{Low: 0.9, High: 1}
	for name, s := range map[string]Score{
		"precision with no positive claims": {TN: 1, Precision: &one},
		"recall with no vulnerable cases":   {TN: 1, Recall: &one},
		"f1 with no positive claims":        {TN: 1, F1: &one},
		"precision interval, no positives":  {TN: 1, PrecisionWilson95: iv},
		"recall interval, no vulnerable":    {TN: 1, RecallWilson95: iv},
		"flags exceed counts":               {TP: 1, Flags: 99, FlagsPerTP: &ninetynine},
		"flags with no flags possible":      {TN: 1, Flags: 1},
	} {
		if raw, err := json.Marshal(s); err == nil {
			t.Errorf("%s: serialised %s, want refusal", name, raw)
		}
	}

	// Positive controls: consistent stated metrics, a partial
	// score with undefined metrics nil, and defined zero
	// precision/F1 when every positive claim was wrong.
	for name, s := range map[string]Score{
		"consistent": {TP: 1, FP: 1, FN: 1, TN: 1, Flags: 2,
			Precision: &half, Recall: &half, F1: &half, FlagsPerTP: &two},
		"partial nil undefined": {TN: 1},
		"defined zero":          {FP: 1, Flags: 1, Precision: &zero, F1: &zero},
	} {
		if _, err := json.Marshal(s); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}
