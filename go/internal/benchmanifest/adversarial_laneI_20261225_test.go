package benchmanifest

// Wave 2 lane I (2026-12-25): label-fold disguises,
// Wilson 95% CIs (protocol §8), and Score JSON
// honesty labels. Offline scoring only: no Autorize
// was run, and these tests claim none.

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// A full-width / combining-mark / long-s spelling is
// the same lab, identity or arm, not a second one:
// each used to validate/score clean, dodging the
// duplicate-unit, owner/attacker and duplicate-arm
// checks that the plain spelling trips.
func TestLabelFoldDisguises20261225(t *testing.T) {
	// Duplicate unit via full-width lab.
	m := sample()
	dup := m.Cases[0]
	dup.ID = "c9"
	dup.Lab = "ｃｒａｐｉ"
	m.Cases = append(m.Cases, dup)
	if probs := strings.Join(m.Validate(), "\n"); !strings.Contains(probs, "same unit") {
		t.Errorf("full-width lab duplicate unit validated: %v", m.Validate())
	}
	// Owner vs disguised same attacker.
	for _, attacker := range []string{"ａｌｉｃｅ", "alice\u0301", "ALICE"} {
		m := sample()
		m.Cases[0].Attacker = attacker
		if probs := strings.Join(m.Validate(), "\n"); !strings.Contains(probs, "owner/attacker") {
			t.Errorf("attacker %q vs owner alice validated: %v", attacker, m.Validate())
		}
	}
	// Long-s identity fold.
	m = sample()
	m.Cases[0].Owner, m.Cases[0].Attacker = "smith", "ſmith"
	if probs := strings.Join(m.Validate(), "\n"); !strings.Contains(probs, "owner/attacker") {
		t.Errorf("long-s attacker validated: %v", m.Validate())
	}
	// Duplicate arm via full-width name.
	arms := map[string]map[string]string{"autorize": {}, "ａｕｔｏｒｉｚｅ": {}}
	if _, _, err := sample().ScoreAll(arms); err == nil {
		t.Error("full-width duplicate arm scored as two arms")
	}
	// Genuinely distinct labels still validate.
	if probs := sample().Validate(); len(probs) != 0 {
		t.Errorf("sample refused: %v", probs)
	}
}

// Wilson interval math against reference values,
// symmetry, endpoint clamping, and undefined n=0.
func TestWilson9520261225(t *testing.T) {
	for _, tc := range []struct {
		x, n   int
		lo, hi float64
	}{
		{0, 10, 0, 0.277533},
		{10, 10, 0.722467, 1},
		{5, 10, 0.236593, 0.763407},
		{1, 3, 0.061492, 0.792340},
		{3, 3, 0.438503, 1},
		{90, 100, 0.825634, 0.944771},
	} {
		iv := wilson95(tc.x, tc.n)
		if iv == nil || math.Abs(iv.Low-tc.lo) > 1e-6 || math.Abs(iv.High-tc.hi) > 1e-6 {
			t.Errorf("wilson95(%d,%d) = %+v, want [%v %v]", tc.x, tc.n, iv, tc.lo, tc.hi)
		}
		// Symmetry: interval for n-x mirrors x.
		mirror := wilson95(tc.n-tc.x, tc.n)
		if math.Abs(mirror.Low-(1-iv.High)) > 1e-12 || math.Abs(mirror.High-(1-iv.Low)) > 1e-12 {
			t.Errorf("wilson95(%d,%d) not symmetric: %+v vs %+v", tc.x, tc.n, iv, mirror)
		}
	}
	if wilson95(0, 0) != nil || wilson95(1, 0) != nil || wilson95(3, 2) != nil {
		t.Error("wilson95 defined for empty/impossible denominator")
	}
	// Perfect precision on 3 cases is not certainty:
	// the interval must say so.
	sc, err := sample().ScoreExternal(map[string]string{
		"c1": "Bypassed!", "c2": "Is enforced!", "c3": "Bypassed!",
	})
	if err != nil {
		t.Fatal(err)
	}
	if sc.Precision == nil || *sc.Precision != 1 ||
		sc.PrecisionWilson95 == nil || sc.PrecisionWilson95.Low > 0.5 {
		t.Errorf("perfect small-N precision without wide CI: %+v", sc)
	}
	if sc.RecallWilson95 == nil {
		t.Errorf("recall CI missing: %+v", sc)
	}
	// No positive claims: precision and its CI are
	// both undefined (JSON null, keys present).
	sc, err = sample().ScoreExternal(map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	if sc.Precision != nil || sc.PrecisionWilson95 != nil || sc.RecallWilson95 == nil {
		t.Errorf("empty-verdict CIs wrong: %+v", sc)
	}
}

// Score JSON carries the same honesty labels as
// autorizeimport.BenchmarkScore, hand-built included:
// labels only, Autorize not run by this tool, seal is
// a hash not a signature.
func TestScoreJSONHonestyLabels20261225(t *testing.T) {
	raw, err := json.Marshal(Score{TP: 1})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["labels_only"] != true || got["autorize_run_by_this_tool"] != false {
		t.Errorf("honesty fields wrong: %s", raw)
	}
	prov, _ := got["ground_truth_provenance"].(string)
	if !strings.Contains(prov, "operator-authored") || !strings.Contains(prov, "not a signature") {
		t.Errorf("provenance wrong: %q", prov)
	}
	for _, key := range []string{"precision_wilson_95", "recall_wilson_95"} {
		if _, ok := got[key]; !ok {
			t.Errorf("JSON missing %q: %s", key, raw)
		}
	}
}
