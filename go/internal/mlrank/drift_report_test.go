package mlrank

import (
	"sort"
	"testing"
)

func TestDriftV1V2Report(t *testing.T) {
	v1 := Generate(20261217, 60000)
	v2 := GenerateV2(20261217, 60000)
	psi := DriftPSI(v1, v2)
	type kv struct {
		n string
		v float64
	}
	var s []kv
	for i, v := range psi {
		s = append(s, kv{FeatureNames[i], v})
	}
	sort.Slice(s, func(i, j int) bool { return s[i].v > s[j].v })
	for _, x := range s {
		t.Logf("PSI %-22s %.4f", x.n, x.v)
	}
}
