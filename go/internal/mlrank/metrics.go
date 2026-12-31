package mlrank

import (
	"math"
	"sort"
)

// Metric honesty rule: an undefined or invalid metric
// returns NaN, never a claimable number. Empty input
// previously read as Brier/ECE 0 (perfect) and AUC 0;
// mismatched lengths panicked or silently truncated;
// NaN scores panicked ECE's bin index. NaN cannot be
// quoted as a benchmark figure.

// AUC is ROC-AUC of scores vs binary labels (rank-sum).
// Scores may be any finite ranking value. Undefined
// (empty, single-class, mismatched, non-finite score,
// label outside {0,1}) returns NaN.
func AUC(scores []float64, labels []int) float64 {
	if len(scores) == 0 || len(scores) != len(labels) {
		return math.NaN()
	}
	for i, sc := range scores {
		if math.IsNaN(sc) || math.IsInf(sc, 0) ||
			(labels[i] != 0 && labels[i] != 1) {
			return math.NaN()
		}
	}
	type pair struct {
		s float64
		y int
	}
	pairs := make([]pair, len(scores))
	pos, neg := 0, 0
	for i := range scores {
		pairs[i] = pair{scores[i], labels[i]}
		if labels[i] == 1 {
			pos++
		} else {
			neg++
		}
	}
	if pos == 0 || neg == 0 {
		return math.NaN()
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].s < pairs[j].s })
	rankSum := 0.0
	for i := 0; i < len(pairs); {
		j := i
		for j < len(pairs) && pairs[j].s == pairs[i].s {
			j++
		}
		avgRank := float64(i+1+j) / 2 // 1-based average rank
		for k := i; k < j; k++ {
			if pairs[k].y == 1 {
				rankSum += avgRank
			}
		}
		i = j
	}
	return (rankSum - float64(pos)*float64(pos+1)/2) /
		(float64(pos) * float64(neg))
}

// BrierScore: mean squared error of score vs label.
// Score is a priority, not a calibrated probability —
// Brier/ECE are reported to keep that honest.
func BrierScore(scores []float64, labels []int) float64 {
	if len(scores) == 0 || len(scores) != len(labels) {
		return math.NaN()
	}
	for i, sc := range scores {
		if !validScoreLabel(sc, labels[i]) {
			return math.NaN()
		}
	}
	sum := 0.0
	for i, s := range scores {
		d := s - float64(labels[i])
		sum += d * d
	}
	return sum / float64(len(scores))
}

// ECE: expected calibration error, 10 equal-width bins.
// Undefined/invalid input returns NaN (see AUC).
func ECE(scores []float64, labels []int) float64 {
	if len(scores) == 0 || len(scores) != len(labels) {
		return math.NaN()
	}
	for i, sc := range scores {
		if !validScoreLabel(sc, labels[i]) {
			return math.NaN()
		}
	}
	type bin struct {
		n, pos int
		sum    float64
	}
	bins := make([]bin, 10)
	for i, s := range scores {
		b := int(clamp(s, 0, 0.999999) * 10)
		bins[b].n++
		bins[b].sum += s
		bins[b].pos += labels[i]
	}
	ece := 0.0
	for _, b := range bins {
		if b.n == 0 {
			continue
		}
		ece += float64(b.n) / float64(len(scores)) *
			math.Abs(b.sum/float64(b.n)-float64(b.pos)/float64(b.n))
	}
	return ece
}

// NDCGAtK: normalised discounted cumulative gain.
// Undefined (k<=0, no ground-truth positives, any
// unlabelled/invalid row, non-finite score) returns
// NaN: ranking quality over unjudged candidates is
// not a measurable claim.
func NDCGAtK(ranked []Ranked, k int) float64 {
	if k <= 0 || len(ranked) == 0 || !rankedOrderValid(ranked) {
		return math.NaN()
	}
	for _, r := range ranked {
		if !r.Row.Label.GroundTruth() ||
			math.IsNaN(r.Score) || math.IsInf(r.Score, 0) ||
			r.Score < 0 || r.Score > 1 {
			return math.NaN()
		}
	}
	if k > len(ranked) {
		k = len(ranked)
	}
	dcg := 0.0
	for i := 0; i < k; i++ {
		if ranked[i].Row.Label.Binary() == 1 {
			dcg += 1 / math.Log2(float64(i+2))
		}
	}
	ideal := 0
	for _, r := range ranked {
		ideal += r.Row.Label.Binary()
	}
	if ideal > k {
		ideal = k
	}
	idcg := 0.0
	for i := 0; i < ideal; i++ {
		idcg += 1 / math.Log2(float64(i+2))
	}
	if idcg == 0 {
		return math.NaN()
	}
	return dcg / idcg
}

// DriftPSI: population stability index per feature
// between reference (train) and current rows. >0.1 watch,
// >0.25 significant drift — retrain/investigate.
func DriftPSI(reference, current []Row) []float64 {
	out := make([]float64, len(FeatureNames))
	// No/invalid data is unknown drift, not zero drift:
	// NaN per feature, so "PSI 0, no drift" can never be
	// claimed from an empty or malformed comparison.
	for i := range out {
		out[i] = math.NaN()
	}
	if len(reference) == 0 || len(current) == 0 {
		return out
	}
	for _, rows := range [][]Row{reference, current} {
		for _, r := range rows {
			if len(r.Features) != len(FeatureNames) {
				return out
			}
			for i, v := range r.Features {
				// Finite but out-of-schema values
				// (lane N2 2026-12-31) are malformed
				// rows too: binning method_write=999
				// quoted a PSI from data Validate
				// would refuse to ship.
				if math.IsNaN(v) || math.IsInf(v, 0) ||
					checkFeatureRange(FeatureNames[i], v) != nil {
					return out
				}
			}
		}
	}
	const bins = 10
	for f := range FeatureNames {
		vals := make([]float64, len(reference))
		for i, r := range reference {
			vals[i] = r.Features[f]
		}
		sort.Float64s(vals)
		if vals[0] == vals[len(vals)-1] {
			// Constant reference (lane D 2026-12-29):
			// every quantile edge sits on the constant,
			// so current values below it fell in the
			// reference's first bin and a total downward
			// shift read PSI 0. Score exact-match vs
			// moved as two bins instead.
			same := 0
			for _, r := range current {
				if r.Features[f] == vals[0] {
					same++
				}
			}
			curSame := math.Max(float64(same)/float64(len(current)), 1e-4)
			curDiff := math.Max(1-float64(same)/float64(len(current)), 1e-4)
			out[f] = (curSame-1)*math.Log(curSame) +
				(curDiff-1e-4)*math.Log(curDiff/1e-4)
			continue
		}
		edges := make([]float64, bins-1)
		for b := 1; b < bins; b++ {
			edges[b-1] = vals[len(vals)*b/bins]
		}
		count := func(rows []Row) []float64 {
			c := make([]float64, bins)
			for _, r := range rows {
				b := sort.Search(len(edges), func(i int) bool {
					return r.Features[f] <= edges[i]
				})
				c[b]++
			}
			for i := range c {
				c[i] = math.Max(c[i]/float64(len(rows)), 1e-4)
			}
			return c
		}
		ref, cur := count(reference), count(current)
		psi := 0.0
		for b := 0; b < bins; b++ {
			psi += (cur[b] - ref[b]) * math.Log(cur[b]/ref[b])
		}
		out[f] = psi
	}
	return out
}
