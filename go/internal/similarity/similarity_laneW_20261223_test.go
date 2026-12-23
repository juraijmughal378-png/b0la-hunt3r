package similarity

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// Lane W (2026-12-23) adversarial review. Thresholds stay
// frozen at 0.85/0.50; these tests pin boundary behaviour
// and the honesty of the printed Reason around them.

// laneWBodies builds owner/cross bodies whose token sets
// share `shared` tokens with `extra` further tokens only
// in the cross body, so Jaccard is shared/(shared+extra).
func laneWBodies(shared, extra int) (string, string) {
	var owner, cross strings.Builder
	for i := 0; i < shared; i++ {
		fmt.Fprintf(&owner, "a%d ", i)
		fmt.Fprintf(&cross, "a%d ", i)
	}
	for i := 0; i < extra; i++ {
		fmt.Fprintf(&cross, "b%d ", i)
	}
	return owner.String(), cross.String()
}

// A similarity just below a frozen threshold must not
// print as the threshold: 0.4996 rendered "0.500 < 0.50"
// (a false inequality) and 0.8496 rendered "0.850" beside
// "Is enforced??", implying the bypass bar was met.
func TestLaneWReasonNeverRoundsAcrossThreshold(t *testing.T) {
	owner, cross := laneWBodies(1249, 1251) // 1249/2500 = 0.4996
	r := Flag(Response{200, owner}, Response{200, cross})
	if r.Verdict != NotBypassed || r.Similarity != 0.4996 {
		t.Fatalf("0.4996 verdict = %+v, want Not bypassed", r)
	}
	if !strings.Contains(r.Reason, "0.4996 < 0.5000") ||
		strings.Contains(r.Reason, "0.500 <") {
		t.Errorf("0.4996 reason = %q, want a true printed inequality", r.Reason)
	}

	owner, cross = laneWBodies(2124, 376) // 2124/2500 = 0.8496
	r = Flag(Response{200, owner}, Response{200, cross})
	if r.Verdict != EnforcedUnknown || r.Similarity != 0.8496 {
		t.Fatalf("0.8496 verdict = %+v, want Is enforced??", r)
	}
	if !strings.Contains(r.Reason, "0.8496") || strings.Contains(r.Reason, "0.850") {
		t.Errorf("0.8496 reason = %q, want the unrounded similarity", r.Reason)
	}
}

// Exact frozen boundaries keep their verdicts and their
// short printed form: 0.85 bypasses (>=), 0.50 does not
// count as below the not-bypassed threshold.
func TestLaneWExactFrozenBoundaries(t *testing.T) {
	owner, cross := laneWBodies(17, 3) // 17/20 = 0.85 exactly
	r := Flag(Response{200, owner}, Response{200, cross})
	if r.Verdict != Bypassed || r.Similarity != 0.85 {
		t.Fatalf("0.85 verdict = %+v, want Bypassed!", r)
	}
	if !strings.Contains(r.Reason, "0.850 >= 0.85") {
		t.Errorf("0.85 reason = %q", r.Reason)
	}

	owner, cross = laneWBodies(1, 1) // 1/2 = 0.50 exactly
	r = Flag(Response{200, owner}, Response{200, cross})
	if r.Verdict != EnforcedUnknown || r.Similarity != 0.50 {
		t.Fatalf("0.50 verdict = %+v, want Is enforced??", r)
	}
	if !strings.Contains(r.Reason, "0.500") {
		t.Errorf("0.50 reason = %q", r.Reason)
	}
}

// A sensitivity threshold that is not a round hundredth
// must not print as one when that would invert the
// comparison: threshold 0.5049 printed as 0.50 made a
// real 0.504 read as "0.504 < 0.50".
func TestLaneWSensitivityThresholdReasonStaysTrue(t *testing.T) {
	cfg := Config{BypassThreshold: 0.85, NotBypassedThreshold: 0.5049}
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	owner, cross := laneWBodies(63, 62) // 63/125 = 0.504
	r := f.Flag(Response{200, owner}, Response{200, cross})
	if r.Verdict != NotBypassed {
		t.Fatalf("0.504 vs 0.5049 verdict = %+v, want Not bypassed", r)
	}
	if strings.HasSuffix(r.Reason, "< 0.50") || !strings.Contains(r.Reason, "0.504 < 0.505") {
		t.Errorf("reason = %q, want a true printed inequality", r.Reason)
	}
}

// Printed similarity/threshold pairs preserve the real
// ordering across a sweep around both frozen thresholds.
func TestLaneWPrintedPairPreservesOrdering(t *testing.T) {
	for _, threshold := range []float64{0.85, 0.50, 0.5049, 0.8499, 0.75, 0.95} {
		for i := -200; i <= 200; i++ {
			sim := threshold + float64(i)*0.0001
			if sim < 0 || sim > 1 {
				continue
			}
			simText, thresholdText := formatSimThreshold(sim, threshold)
			printedSim, err := strconv.ParseFloat(simText, 64)
			if err != nil {
				t.Fatalf("sim text %q unparseable: %v", simText, err)
			}
			printedThreshold, err := strconv.ParseFloat(thresholdText, 64)
			if err != nil {
				t.Fatalf("threshold text %q unparseable: %v", thresholdText, err)
			}
			if relation(printedSim, printedThreshold) != relation(sim, threshold) {
				t.Errorf("sim %v threshold %v printed %s/%s inverts ordering",
					sim, threshold, simText, thresholdText)
			}
		}
	}
}
