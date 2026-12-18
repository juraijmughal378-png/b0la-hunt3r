package mlrank

import (
	"math"
	"sort"
)

// ConformalThreshold returns the split-conformal
// nonconformity quantile for LAC scores s=1-p_true at
// coverage 1-alpha, fitted on calibration scores/labels.
// Guarantee needs exchangeability — under drift it
// degrades, which is why DriftPSI exists. Ranking use:
// candidates whose prediction set is {confirmed} go
// first; ambiguous sets are deferred, never dropped.
func ConformalThreshold(scores []float64, labels []int, alpha float64) float64 {
	if len(scores) == 0 || alpha <= 0 || alpha >= 1 {
		return 1
	}
	nc := make([]float64, len(scores))
	for i, s := range scores {
		p := s
		if labels[i] == 0 {
			p = 1 - s
		}
		nc[i] = 1 - p
	}
	sort.Float64s(nc)
	k := int(math.Ceil(float64(len(nc)+1) * (1 - alpha)))
	if k > len(nc) {
		k = len(nc)
	}
	if k < 1 {
		k = 1
	}
	return nc[k-1]
}

// PredictionSet returns which labels are in the conformal
// set for a score: subset of {"confirmed","not_confirmed"}.
func PredictionSet(score, qhat float64) []string {
	var out []string
	if 1-score <= qhat {
		out = append(out, "confirmed")
	}
	if score <= qhat {
		out = append(out, "not_confirmed")
	}
	return out
}

// Coverage measures empirical conformal coverage.
func Coverage(scores []float64, labels []int, qhat float64) float64 {
	if len(scores) == 0 {
		return 0
	}
	hit := 0
	for i, s := range scores {
		set := PredictionSet(s, qhat)
		want := "not_confirmed"
		if labels[i] == 1 {
			want = "confirmed"
		}
		for _, v := range set {
			if v == want {
				hit++
			}
		}
	}
	return float64(hit) / float64(len(scores))
}
