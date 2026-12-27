package mlrank

import (
	"math"
	"sort"
)

// Conformal set members are ORDER labels only. They are
// deliberately not "confirmed"/"not_confirmed": those
// are oracle verdict words in this project, and a
// ranking set must never be readable as a finding or a
// clearance. RankFirst = test first, RankDeferred =
// test later; everything is still oracle-tested.
const (
	RankFirst    = "rank_first"
	RankDeferred = "rank_deferred"
)

// validScoreLabel checks one calibration pair: score is
// a ranking priority in [0,1], label is binary.
func validScoreLabel(score float64, label int) bool {
	return !math.IsNaN(score) && !math.IsInf(score, 0) &&
		score >= 0 && score <= 1 && (label == 0 || label == 1)
}

// ConformalThreshold returns the split-conformal
// nonconformity quantile for LAC scores s=1-p_true at
// coverage 1-alpha, fitted on calibration scores/labels.
// Guarantee needs exchangeability — under drift it
// degrades, which is why DriftPSI exists. Ranking use:
// candidates whose prediction set is {rank_first} go
// first; ambiguous sets are deferred, never dropped.
//
// Invalid calibration input (mismatched lengths, labels
// outside {0,1}, scores outside [0,1] or non-finite,
// alpha outside (0,1) including NaN) returns 1, the
// maximally ambiguous threshold: every set then holds
// both order labels, so bad calibration can defer
// everything but can never promote anything.
func ConformalThreshold(scores []float64, labels []int, alpha float64) float64 {
	if len(scores) == 0 || len(scores) != len(labels) ||
		math.IsNaN(alpha) || alpha <= 0 || alpha >= 1 {
		return 1
	}
	nc := make([]float64, len(scores))
	for i, s := range scores {
		if !validScoreLabel(s, labels[i]) {
			return 1
		}
		p := s
		if labels[i] == 0 {
			p = 1 - s
		}
		nc[i] = 1 - p
	}
	sort.Float64s(nc)
	k := int(math.Ceil(float64(len(nc)+1) * (1 - alpha)))
	if k > len(nc) {
		// Calibration set too small for alpha
		// (review 2026-12-27): honest qhat is the
		// full set, never a clamped quantile
		// quoting coverage the maths cannot give.
		return 1
	}
	if k < 1 {
		k = 1
	}
	return nc[k-1]
}

// PredictionSet returns which order labels are in the
// conformal set for a score: a subset of
// {"rank_first","rank_deferred"}, never empty. Invalid
// score/qhat (non-finite or outside [0,1]) yields both
// labels — ambiguous/deferred, never a singleton.
func PredictionSet(score, qhat float64) []string {
	if math.IsNaN(score) || math.IsInf(score, 0) ||
		score < 0 || score > 1 ||
		math.IsNaN(qhat) || math.IsInf(qhat, 0) ||
		qhat < 0 || qhat > 1 {
		return []string{RankFirst, RankDeferred}
	}
	var out []string
	if 1-score <= qhat {
		out = append(out, RankFirst)
	}
	if score <= qhat {
		out = append(out, RankDeferred)
	}
	if len(out) == 0 {
		// qhat below both nonconformities: the set is
		// empty in textbook LAC, but an empty ranking
		// set reads as "dropped/cleared" here. Defer.
		out = append(out, RankDeferred)
	}
	return out
}

// Coverage measures empirical conformal coverage.
// Undefined input (empty, mismatched, invalid
// score/label/qhat) returns NaN — never 0, which would
// read as a measured coverage figure.
func Coverage(scores []float64, labels []int, qhat float64) float64 {
	if len(scores) == 0 || len(scores) != len(labels) ||
		math.IsNaN(qhat) || math.IsInf(qhat, 0) ||
		qhat < 0 || qhat > 1 {
		return math.NaN()
	}
	hit := 0
	for i, s := range scores {
		if !validScoreLabel(s, labels[i]) {
			return math.NaN()
		}
		// Textbook LAC membership, computed directly:
		// PredictionSet maps an empty set to deferred
		// for ordering, and that deferral must not be
		// counted as a coverage hit here.
		if labels[i] == 1 && 1-s <= qhat ||
			labels[i] == 0 && s <= qhat {
			hit++
		}
	}
	return float64(hit) / float64(len(scores))
}
