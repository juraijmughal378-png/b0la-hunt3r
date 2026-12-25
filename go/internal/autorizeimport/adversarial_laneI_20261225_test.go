package autorizeimport

// Wave 2 lane I (2026-12-25): Wilson 95% CIs
// (protocol §8) and Markdown endpoint honesty.
// Offline label scoring only: no Autorize was run.

import (
	"math"
	"strings"
	"testing"
)

func TestWilson9520261225(t *testing.T) {
	for _, tc := range []struct {
		x, n   int
		lo, hi float64
	}{
		{0, 10, 0, 0.277533},
		{10, 10, 0.722467, 1},
		{5, 10, 0.236593, 0.763407},
		{3, 3, 0.438503, 1},
	} {
		iv := wilson95(tc.x, tc.n)
		if iv == nil || math.Abs(iv.Low-tc.lo) > 1e-6 || math.Abs(iv.High-tc.hi) > 1e-6 {
			t.Errorf("wilson95(%d,%d) = %+v, want [%v %v]", tc.x, tc.n, iv, tc.lo, tc.hi)
		}
	}
	if wilson95(0, 0) != nil {
		t.Error("wilson95 defined for n=0")
	}
	// Perfect precision/recall on a tiny set carries a
	// wide CI in struct, JSON shape and Markdown; an
	// undefined ratio carries a nil CI, not [0,1].
	sc, err := ScoreVerdicts(
		Result{Verdicts: []Verdict{
			{CaseID: "c1", Label: Positive},
			{CaseID: "c2", Label: Negative},
		}},
		[]GroundTruth{
			{CaseID: "c1", Vulnerable: true, Class: "read"},
			{CaseID: "c2", Vulnerable: false, Class: "read"},
		})
	if err != nil {
		t.Fatal(err)
	}
	if sc.PrecisionWilson95 == nil || sc.PrecisionWilson95.Low > 0.5 ||
		sc.RecallWilson95 == nil || sc.RecallWilson95.Low > 0.5 {
		t.Errorf("small-N perfect score CIs too narrow/missing: %+v", sc.Metrics)
	}
	if md := sc.Markdown(); !strings.Contains(md, "Wilson 95% CI") {
		t.Errorf("Markdown missing Wilson CI:\n%s", md)
	}
	empty, err := ScoreVerdicts(Result{}, []GroundTruth{{CaseID: "c1", Vulnerable: true}})
	if err != nil {
		t.Fatal(err)
	}
	if empty.Precision != nil || empty.PrecisionWilson95 != nil {
		t.Errorf("undefined precision gained a CI: %+v", empty.Metrics)
	}
	if empty.RecallWilson95 == nil || empty.RecallWilson95.Low != 0 {
		t.Errorf("recall 0/1 CI wrong: %+v", empty.RecallWilson95)
	}
}

// Markdown rounding must not manufacture endpoints,
// and hand-built impossible figures must not print
// as measurements (the verdictbench rule).
func TestMarkdownEndpointHonesty20261225(t *testing.T) {
	nearPerfect := 2499.0 / 2500.0
	nearZero := 1.0 / 2500.0
	over := 2.5
	s := BenchmarkScore{}
	s.TP, s.FP, s.Total, s.Vulnerable, s.Matched = 2499, 1, 2500, 2500, 2500
	s.Precision, s.Recall, s.F1 = &nearPerfect, &nearPerfect, &nearZero
	s.Coverage, s.UncertainRate = &nearPerfect, &nearZero
	md := s.Markdown()
	for _, want := range []string{"| Precision | <1.000", "| Recall | <1.000",
		"| F1 | >0.000", "<1.000 (<100.0%)", ">0.000 (>0.0%)"} {
		if !strings.Contains(md, want) {
			t.Errorf("Markdown missing %q:\n%s", want, md)
		}
	}
	// Exact endpoints stay exact.
	one, zero := 1.0, 0.0
	s.Precision, s.Recall, s.F1 = &one, &zero, &zero
	s.PrecisionWilson95, s.RecallWilson95 = nil, nil
	md = s.Markdown()
	if !strings.Contains(md, "| Precision | 1.000") || !strings.Contains(md, "| F1 | 0.000") {
		t.Errorf("exact endpoints misrendered:\n%s", md)
	}
	// Hand-built impossible figures: out-of-range
	// ratio and negative counts never print raw.
	s.Precision = &over
	s.TP, s.Extra = -5, -2
	s.ByClass = []ClassScore{{Class: "read"}}
	s.ByClass[0].TP = -7
	md = s.Markdown()
	if strings.Contains(md, "2.500") || strings.Contains(md, "| TP | -5") ||
		strings.Contains(md, "| read | 0 | 0 | -7") || strings.Contains(md, "excluded): -2") {
		t.Errorf("hand-built impossible figures printed raw:\n%s", md)
	}
	if !strings.Contains(md, "n/a (out of range)") {
		t.Errorf("out-of-range precision not n/a:\n%s", md)
	}
}
