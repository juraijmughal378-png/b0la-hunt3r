package permtrend

import (
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
)

// Lane G (2026-12-30): shape hardening covered only
// the top level and gate, so a lone case-variant key
// inside a snapshot/step/history ("Planned",
// "Row_ID") still filled the field through Go's
// case-insensitive matching while other readers see
// a different member. ValidateTrend also compared
// NaN step/headline percents with > tolerance, which
// NaN always passes.
func TestReview20261230NestedCaseVariantKeysAndNaN(t *testing.T) {
	tr, err := Build([]permcoverage.Report{
		snap(t, clean("r1")), snap(t, clean("r1")), snap(t, clean("r1")),
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(tr)
	if _, err := ParseTrend(raw); err != nil {
		t.Fatalf("clean trend refused: %v", err)
	}
	for _, mut := range []string{
		strings.Replace(string(raw), `"planned":`, `"Planned":`, 1),
		strings.Replace(string(raw), `"from_index":`, `"From_Index":`, 1),
		strings.Replace(string(raw), `"row_id":`, `"Row_ID":`, 1),
		strings.Replace(string(raw), `"final_state":`, `"final_ſtate":`, 1),
	} {
		if mut == string(raw) {
			t.Fatal("mutation did not apply")
		}
		if _, err := ParseTrend([]byte(mut)); err == nil {
			t.Errorf("ParseTrend accepted nested case-variant key: %.90s", mut)
		}
	}
	mut := tr
	mut.Steps = append([]Step(nil), tr.Steps...)
	mut.Steps[0].CoverageDelta = math.NaN()
	if err := ValidateTrend(mut); err == nil {
		t.Error("ValidateTrend accepted NaN step coverage delta")
	}
	mut = tr
	mut.LargestDrop, mut.MinCoverage = math.NaN(), math.NaN()
	if err := ValidateTrend(mut); err == nil {
		t.Error("ValidateTrend accepted NaN headline percents")
	}
	// Positive control: finite genuine trend validates.
	if err := ValidateTrend(tr); err != nil {
		t.Fatalf("genuine trend refused: %v", err)
	}
}

// Lane G (2026-12-30): the min-final gate reason is
// formatted to two decimals, so a genuine threshold
// just above final coverage (50.001 vs 50) renders
// "50.00% below 50.00%"; ParseTrend demanded the
// parsed threshold exceed final coverage and refused
// its own artefact.
func TestReview20261230MinFinalReasonRoundingRoundTrips(t *testing.T) {
	tr, err := Build([]permcoverage.Report{
		snap(t, clean("r1"), clean("r2")),
		snap(t, clean("r1"), clean("r2")),
		snap(t, clean("r1"), clean("r2")),
	}, Options{MinFinalSet: true, MinFinalCoverage: 50.001})
	if err != nil {
		t.Fatal(err)
	}
	if !tr.Gate.Tripped || tr.FinalCoverage != 50 {
		t.Fatalf("gate/final = %+v %v", tr.Gate, tr.FinalCoverage)
	}
	raw, _ := json.Marshal(tr)
	if _, err := ParseTrend(raw); err != nil {
		t.Fatalf("genuine rounded min-final trend refused: %v", err)
	}
	// A threshold a full cent below final coverage
	// cannot have tripped and must still refuse.
	mut := tr
	mut.Gate.Reasons = []string{"final coverage 50.00% below 49.99%"}
	raw, _ = json.Marshal(mut)
	if _, err := ParseTrend(raw); err == nil {
		t.Error("ParseTrend accepted min-final reason below final coverage")
	}
}

// Lane G: evaluated/reason order is fixed by
// evaluate; a permuted gate is hand-edited.
func TestReview20261230GateOrderCanonical(t *testing.T) {
	tr, err := Build([]permcoverage.Report{
		snap(t, conf("r1")), snap(t, clean("r1")), snap(t, conf("r1")),
	}, Options{FailOnFlap: true, FailOnAnyRegression: true, FailOnFinalConfirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Gate.Reasons) < 2 {
		t.Fatalf("gate = %+v", tr.Gate)
	}
	raw, _ := json.Marshal(tr)
	if _, err := ParseTrend(raw); err != nil {
		t.Fatalf("clean trend refused: %v", err)
	}
	mut := tr
	mut.Gate.Evaluated = append([]string(nil), tr.Gate.Evaluated...)
	mut.Gate.Evaluated[0], mut.Gate.Evaluated[1] = mut.Gate.Evaluated[1], mut.Gate.Evaluated[0]
	raw, _ = json.Marshal(mut)
	if _, err := ParseTrend(raw); err == nil {
		t.Error("ParseTrend accepted permuted gate evaluated order")
	}
	mut = tr
	mut.Gate.Reasons = append([]string(nil), tr.Gate.Reasons...)
	mut.Gate.Reasons[0], mut.Gate.Reasons[1] = mut.Gate.Reasons[1], mut.Gate.Reasons[0]
	raw, _ = json.Marshal(mut)
	if _, err := ParseTrend(raw); err == nil {
		t.Error("ParseTrend accepted permuted gate reason order")
	}
}
