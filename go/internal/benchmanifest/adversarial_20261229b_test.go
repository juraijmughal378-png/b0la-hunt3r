package benchmanifest

import (
	"encoding/json"
	"math"
	"testing"
)

// Lane Y second pass (2026-12-29): MarshalJSON forced the
// honesty labels on hand-built scores but emitted
// impossible figures beside them — negative or
// over-cap counts, ratios outside [0,1], inverted Wilson
// intervals — as if they were a scored result.
func TestHandBuiltScoreMarshalRefusesImpossible20261229b(t *testing.T) {
	over, neg := 2.5, -0.5
	maxInt := math.MaxInt
	for name, s := range map[string]Score{
		"negative tp":      {TP: -1},
		"over-cap tp":      {TP: maxInt},
		"negative flags":   {Flags: -3},
		"precision over 1": {TP: 1, Precision: &over},
		"recall negative":  {Recall: &neg},
		"wilson inverted":  {PrecisionWilson95: &Interval{Low: 0.9, High: 0.1}},
		"wilson over 1":    {RecallWilson95: &Interval{Low: 0.5, High: 1.5}},
	} {
		if _, err := json.Marshal(s); err == nil {
			t.Errorf("%s marshalled: %+v", name, s)
		}
	}
	// Controls: partial and empty hand-built scores (the
	// pinned honesty-label shape) still marshal.
	for _, s := range []Score{{}, {TP: 1}} {
		raw, err := json.Marshal(s)
		if err != nil {
			t.Errorf("control %+v no longer marshals: %v", s, err)
		} else if len(raw) == 0 {
			t.Errorf("control %+v marshalled empty", s)
		}
	}
}
