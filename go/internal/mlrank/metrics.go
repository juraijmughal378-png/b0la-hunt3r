package mlrank

import (
	"math"
	"sort"
)

// AUC is ROC-AUC of scores vs binary labels (rank-sum).
func AUC(scores []float64, labels []int) float64 {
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
		return 0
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
	return (rankSum - float64(pos*(pos+1))/2) / float64(pos*neg)
}

// BrierScore: mean squared error of score vs label.
// Score is a priority, not a calibrated probability —
// Brier/ECE are reported to keep that honest.
func BrierScore(scores []float64, labels []int) float64 {
	if len(scores) == 0 {
		return 0
	}
	sum := 0.0
	for i, s := range scores {
		d := s - float64(labels[i])
		sum += d * d
	}
	return sum / float64(len(scores))
}

// ECE: expected calibration error, 10 equal-width bins.
func ECE(scores []float64, labels []int) float64 {
	if len(scores) == 0 {
		return 0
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
func NDCGAtK(ranked []Ranked, k int) float64 {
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
		return 0
	}
	return dcg / idcg
}

// DriftPSI: population stability index per feature
// between reference (train) and current rows. >0.1 watch,
// >0.25 significant drift — retrain/investigate.
func DriftPSI(reference, current []Row) []float64 {
	out := make([]float64, len(FeatureNames))
	if len(reference) == 0 || len(current) == 0 {
		return out
	}
	const bins = 10
	for f := range FeatureNames {
		vals := make([]float64, len(reference))
		for i, r := range reference {
			vals[i] = r.Features[f]
		}
		sort.Float64s(vals)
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
