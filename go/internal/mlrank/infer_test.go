package mlrank

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func fixtureWeights(t *testing.T) []byte {
	t.Helper()
	// One stump on key_overlap_other (index 15):
	// overlap > 0.5 -> +2, else -2.
	feat, thr := 15, 0.5
	pos, neg := 2.0, -2.0
	m := Model{Format: "bola-rank-weights/v1",
		Features: FeatureNames,
		Trees: []node{{SplitFeature: &feat, Threshold: &thr,
			DecisionType: "<=",
			Left:         &node{LeafValue: &neg},
			Right:        &node{LeafValue: &pos}}}}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestInferScoreAndRank(t *testing.T) {
	m, err := LoadModel(fixtureWeights(t))
	if err != nil {
		t.Fatal(err)
	}
	hi := Row{Features: make([]float64, len(FeatureNames)),
		Label: LabelConfirmed}
	hi.Features[15] = 0.95
	lo := Row{Features: make([]float64, len(FeatureNames)),
		Label: LabelDefended}
	lo.Features[15] = 0.1
	ranked, err := m.Rank([]Row{lo, hi})
	if err != nil {
		t.Fatal(err)
	}
	if ranked[0].Row.Label != LabelConfirmed ||
		ranked[0].Score < 0.85 || ranked[1].Score > 0.15 {
		t.Fatalf("rank wrong: %+v", ranked)
	}
	if PrecisionAtK(ranked, 1) != 1 {
		t.Fatal("precision@1 != 1")
	}
	// Rank drops nothing.
	if len(ranked) != 2 {
		t.Fatal("rank filtered rows")
	}
}

func TestLoadModelRejectsSchemaDrift(t *testing.T) {
	raw := strings.Replace(string(fixtureWeights(t)),
		"method_write", "renamed_feature", 1)
	if _, err := LoadModel([]byte(raw)); err == nil {
		t.Fatal("schema drift accepted")
	}
}

// TestRealWeightsRankHoldout runs the actual trained
// weights (labs/ml, local CPU validation of the Kaggle
// notebook) over a fresh synthetic holdout seed and
// requires ranking to beat the status heuristic band.
// Skips cleanly when weights are absent (fresh clone).
func TestRealWeightsRankHoldout(t *testing.T) {
	raw, err := os.ReadFile("../../../labs/ml/bola-rank-weights.json")
	if err != nil {
		t.Skip("trained weights not present")
	}
	m, err := LoadModel(raw)
	if err != nil {
		t.Fatal(err)
	}
	ranked, err := m.Rank(Generate(424242, 5000))
	if err != nil {
		t.Fatal(err)
	}
	if p := PrecisionAtK(ranked, 500); p < 0.9 {
		t.Fatalf("precision@500=%.3f want >=0.9 (synthetic)", p)
	}
}

func TestTestsToFirstConfirmedMetric(t *testing.T) {
	mk := func(l Label) Ranked { return Ranked{Row: Row{Label: l}} }
	ranked := []Ranked{mk(LabelDefended), mk(LabelPublic),
		mk(LabelConfirmed), mk(LabelShared), mk(LabelConfirmed)}
	if got := TestsToFirstConfirmed(ranked); got != 3 {
		t.Fatalf("first=%d want 3", got)
	}
	if got := MeanTestsToFirstKConfirmed(ranked, 2); got != 4 {
		t.Fatalf("mean2=%v want 4", got)
	}
	if got := TestsToFirstConfirmed(ranked[:2]); got != -1 {
		t.Fatalf("none=%d want -1", got)
	}
}
