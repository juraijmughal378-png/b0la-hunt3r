package verdictbench

// Wave 6 lane AH (2026-12-25): timing honesty second pass.
// Nonzero elapsed must not print as zero, an inflated
// CorpusSize must not shrink per-case timing, and the
// oracle/similarity work asymmetry must be disclosed.
// Offline synthetic scoring only: real Autorize not run.

import (
	"strings"
	"testing"
	"time"
)

func TestLaneAHNonzeroTimingNeverPrintsZero(t *testing.T) {
	r := Report{
		CorpusSize: 1, Iterations: 1,
		SimilarityElapsed: 400 * time.Nanosecond,
		OracleElapsed:     400 * time.Nanosecond,
		Cases:             []CaseResult{{ID: "only"}},
	}
	text := r.Text()
	if !strings.Contains(text, "similarity <0.001 ms total, 0.40 us/case") ||
		!strings.Contains(text, "oracle <0.001 ms total, 0.40 us/case") {
		t.Errorf("nonzero timing misrendered:\n%s", text)
	}
	// Per-case figure below display precision: <0.01, not 0.00.
	r.Iterations = MaxIterations
	if text := r.Text(); !strings.Contains(text, "<0.01 us/case") ||
		strings.Contains(text, "0.00 us/case") {
		t.Errorf("sub-precision per-case timing printed as zero:\n%s", text)
	}
	if got := formatMs(0); got != "0.000" {
		t.Errorf("formatMs(0) = %q, want 0.000", got)
	}
	if got := formatUs(0); got != "0.00" {
		t.Errorf("formatUs(0) = %q, want 0.00", got)
	}
}

func TestLaneAHInflatedCorpusSizeCannotShrinkPerCaseTiming(t *testing.T) {
	r := Report{
		CorpusSize: 10000, VulnerableCount: 5000, Iterations: 1,
		SimilarityElapsed: 10 * time.Millisecond,
		Cases:             []CaseResult{{ID: "only"}},
	}
	text := r.Text()
	// One listed case: 10 ms over 1 case is 10000 us/case,
	// not the 1.00 us/case the inflated denominator gave.
	if !strings.Contains(text, "cases: 1 (1 ground-truth vulnerable, 0 not reportable") ||
		!strings.Contains(text, "10000.00 us/case") {
		t.Errorf("inflated corpus size survived:\n%s", text)
	}
	// Summary-only report (no case rows) keeps its figures.
	r.Cases = nil
	if text := r.Text(); !strings.Contains(text, "cases: 10000") {
		t.Errorf("summary-only corpus size changed:\n%s", text)
	}
}

func TestLaneAHTimingWorkAsymmetryDisclosed(t *testing.T) {
	text := Report{CorpusSize: 1, Iterations: 1}.Text()
	if !strings.Contains(text, "two judgements per case") ||
		!strings.Contains(text, "not like-for-like") {
		t.Errorf("timing asymmetry not disclosed:\n%s", text)
	}
}
