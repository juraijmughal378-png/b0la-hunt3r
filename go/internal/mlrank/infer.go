package mlrank

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
)

// Model is a LightGBM tree ensemble exported as JSON
// (bola-rank-weights/v1, produced by the Kaggle
// notebook). Pure-Go inference: no cgo, single binary
// preserved. Score is a ranking priority in (0,1) —
// never a verdict. The oracle confirms; this only
// decides what gets tested first.
type Model struct {
	Format   string   `json:"format"`
	Features []string `json:"features"`
	Trees    []node   `json:"trees"`
}

type node struct {
	SplitFeature *int     `json:"split_feature"`
	Threshold    *float64 `json:"threshold"`
	DecisionType string   `json:"decision_type"`
	Left         *node    `json:"left_child"`
	Right        *node    `json:"right_child"`
	LeafValue    *float64 `json:"leaf_value"`
}

// LoadModel parses and validates exported weights. The
// feature list must match the frozen schema exactly —
// a silent mismatch would rank on wrong features.
func LoadModel(data []byte) (*Model, error) {
	// Duplicate keys silently keep the last value in
	// Go's decoder (review 2026-12-28): a reviewed
	// "trees"/"leaf_value" could be replaced by a
	// second one scoring the opposite way. Same rule
	// ParseExport already applies to exports.
	if err := rejectDuplicateKeys(data); err != nil {
		return nil, fmt.Errorf("mlrank: parse weights: %w", err)
	}
	var m Model
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("mlrank: parse weights: %w", err)
	}
	if m.Format != "bola-rank-weights/v1" {
		return nil, fmt.Errorf("mlrank: unknown weights format") // never echo operator text
	}
	if len(m.Features) != len(FeatureNames) {
		return nil, fmt.Errorf("mlrank: weights have %d features, schema %d",
			len(m.Features), len(FeatureNames))
	}
	for i, f := range m.Features {
		if f != FeatureNames[i] {
			return nil, fmt.Errorf(
				"mlrank: feature %d does not match schema", i)
		}
	}
	if len(m.Trees) == 0 {
		return nil, fmt.Errorf("mlrank: weights contain no trees")
	}
	if len(m.Trees) > maxTrees {
		return nil, fmt.Errorf("mlrank: weights contain too many trees")
	}
	// Validate every node now, at load: a split feature
	// outside the schema panicked Score, a malformed
	// node silently scored 0 (priority 0.5), and leaf
	// magnitudes near float overflow made the summed
	// score saturate to the wrong sign. Real exported
	// weights are ~10^2 trees, depth <30, |leaf| ~1.
	nodes := 0
	for i := range m.Trees {
		if err := validateNode(&m.Trees[i], 0, &nodes); err != nil {
			return nil, err
		}
	}
	return &m, nil
}

const (
	maxTrees         = 10000
	maxTreeDepth     = 128
	maxTreeNodes     = 1000000
	maxLeafMagnitude = 1e4
)

func validateNode(n *node, depth int, nodes *int) error {
	*nodes++
	if depth > maxTreeDepth || *nodes > maxTreeNodes {
		return fmt.Errorf("mlrank: weights tree too large")
	}
	if n.LeafValue != nil {
		if n.SplitFeature != nil || n.Threshold != nil ||
			n.Left != nil || n.Right != nil {
			return fmt.Errorf("mlrank: weights node is both leaf and split")
		}
		if math.IsNaN(*n.LeafValue) || math.IsInf(*n.LeafValue, 0) ||
			math.Abs(*n.LeafValue) > maxLeafMagnitude {
			return fmt.Errorf("mlrank: weights leaf value out of range")
		}
		return nil
	}
	if n.SplitFeature == nil || n.Threshold == nil ||
		n.Left == nil || n.Right == nil {
		return fmt.Errorf("mlrank: weights split node incomplete")
	}
	if *n.SplitFeature < 0 || *n.SplitFeature >= len(FeatureNames) {
		return fmt.Errorf("mlrank: weights split feature out of range")
	}
	if math.IsNaN(*n.Threshold) || math.IsInf(*n.Threshold, 0) {
		return fmt.Errorf("mlrank: weights threshold not finite")
	}
	if n.DecisionType != "" && n.DecisionType != "<=" &&
		n.DecisionType != ">" {
		return fmt.Errorf("mlrank: weights decision type unsupported")
	}
	if err := validateNode(n.Left, depth+1, nodes); err != nil {
		return err
	}
	return validateNode(n.Right, depth+1, nodes)
}

func (n *node) eval(features []float64) float64 {
	for n.LeafValue == nil {
		if n.SplitFeature == nil || n.Threshold == nil ||
			n.Left == nil || n.Right == nil {
			return 0
		}
		if *n.SplitFeature < 0 || *n.SplitFeature >= len(features) {
			return 0
		}
		v := features[*n.SplitFeature]
		goLeft := v <= *n.Threshold
		if n.DecisionType == ">" {
			goLeft = !goLeft
		}
		if goLeft {
			n = n.Left
		} else {
			n = n.Right
		}
	}
	return *n.LeafValue
}

// Score returns ranking priority in (0,1): sigmoid of
// summed leaf values (LightGBM binary objective).
func (m *Model) Score(features []float64) (float64, error) {
	if m == nil || len(m.Trees) == 0 {
		// A zero/hand-built model never passed
		// LoadModel's treeless-weights rejection;
		// scoring it returned exactly 0.5 for every
		// row — a plausible priority from no model.
		return 0, fmt.Errorf("mlrank: model has no trees")
	}
	if len(features) != len(FeatureNames) {
		return 0, fmt.Errorf("mlrank: %d features, schema %d",
			len(features), len(FeatureNames))
	}
	for i, v := range features {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			// A NaN feature silently took the right
			// branch at every split and produced a
			// plausible-looking priority.
			return 0, fmt.Errorf(
				"mlrank: feature %s not finite", FeatureNames[i])
		}
		if checkFeatureRange(FeatureNames[i], v) != nil {
			// Lane N2 wave2: finite out-of-schema
			// features scored a plausible priority
			// from a row Validate refuses.
			return 0, fmt.Errorf(
				"mlrank: feature %s out of schema range", FeatureNames[i])
		}
	}
	sum := 0.0
	for i := range m.Trees {
		sum += m.Trees[i].eval(features)
	}
	if math.IsNaN(sum) || math.IsInf(sum, 0) {
		return 0, fmt.Errorf("mlrank: score sum not finite")
	}
	// Numerically stable sigmoid.
	var score float64
	if sum >= 0 {
		score = 1 / (1 + math.Exp(-sum))
	} else {
		e := math.Exp(sum)
		score = e / (1 + e)
	}
	// Never exactly 0 or 1 (lane N2 2026-12-31): a
	// large valid leaf sum saturates the sigmoid to
	// an endpoint in float64, and a ranking priority
	// must not read as certainty or clearance. Order
	// only; the oracle confirms.
	if score >= 1 {
		score = math.Nextafter(1, 0)
	}
	if score <= 0 {
		score = math.Nextafter(0, 1)
	}
	return score, nil
}

// Ranked pairs a row with its priority.
type Ranked struct {
	Row   Row
	Score float64
}

// Rank orders rows by descending priority. Order only:
// no row is dropped, filtered or labelled by the model.
func (m *Model) Rank(rows []Row) ([]Ranked, error) {
	out := make([]Ranked, len(rows))
	for i, r := range rows {
		s, err := m.Score(r.Features)
		if err != nil {
			return nil, err
		}
		out[i] = Ranked{Row: r, Score: s}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Score > out[j].Score
	})
	return out, nil
}

// PrecisionAtK measures ranking quality on labelled
// rows: fraction of top-k that are oracle-confirmed.
// Undefined (k<=0, empty, any unlabelled/invalid row in
// the top-k, non-finite score) returns NaN, never 0:
// precision over unjudged candidates is not a claim.
// rankedOrderValid reports descending-score order
// (lane N2 wave3): PrecisionAtK/NDCGAtK quote top-k
// quality, and an unsorted hand-built list could
// place a confirmed row first on the lowest score
// and quote perfect ranking the scores refute.
func rankedOrderValid(ranked []Ranked) bool {
	for i := 1; i < len(ranked); i++ {
		if ranked[i].Score > ranked[i-1].Score {
			return false
		}
	}
	return true
}

func PrecisionAtK(ranked []Ranked, k int) float64 {
	if k <= 0 || len(ranked) == 0 || !rankedOrderValid(ranked) {
		return math.NaN()
	}
	if k > len(ranked) {
		k = len(ranked)
	}
	for _, r := range ranked[:k] {
		if !r.Row.Label.GroundTruth() ||
			math.IsNaN(r.Score) || math.IsInf(r.Score, 0) ||
			r.Score < 0 || r.Score > 1 {
			return math.NaN()
		}
	}
	hits := 0
	for _, r := range ranked[:k] {
		hits += r.Row.Label.Binary()
	}
	return float64(hits) / float64(k)
}

// TestsToFirstConfirmed returns how many candidates must
// be oracle-tested, in ranked order, to reach the first
// confirmed row (1-based), or -1 if none. This is the
// field metric that decides whether ranking ships:
// ranked vs unranked on live labs.
func TestsToFirstConfirmed(ranked []Ranked) int {
	for i, r := range ranked {
		if r.Row.Label == LabelConfirmed {
			return i + 1
		}
	}
	return -1
}

// MeanTestsToFirstKConfirmed averages the position of
// the first k confirmed rows (testing effort to collect
// k proofs). Returns -1 if fewer than k exist.
func MeanTestsToFirstKConfirmed(ranked []Ranked, k int) float64 {
	if k <= 0 {
		return -1
	}
	sum, found := 0, 0
	for i, r := range ranked {
		if r.Row.Label == LabelConfirmed {
			sum += i + 1
			found++
			if found == k {
				return float64(sum) / float64(k)
			}
		}
	}
	return -1
}
