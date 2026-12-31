package permtrend

// Wave3 lane C adversarial (2026-12-31): histories
// sorted priority ASCENDING while every other surface
// orders execution higher-priority-first, burying the
// P1 delete row below P3 reads in the same flap class.

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
)

func TestWave3LaneCHistoriesPriorityDesc(t *testing.T) {
	a := snap(t, clean("r1"), clean("r2"))
	b := snap(t, clean("r1"), clean("r2"))
	c := snap(t, clean("r1"), clean("r2"))
	tr, err := Build([]permcoverage.Report{a, b, c}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	// Same flap/transition class: DELETE r2 (priority 90)
	// must precede GET r1 (priority 10).
	if len(tr.Histories) < 2 || tr.Histories[0].RowID != "r2" {
		t.Fatalf("histories order: %+v", tr.Histories)
	}
	raw, _ := json.Marshal(tr)
	if _, err := ParseTrend(raw); err != nil {
		t.Fatalf("genuine trend refused: %v", err)
	}
}
