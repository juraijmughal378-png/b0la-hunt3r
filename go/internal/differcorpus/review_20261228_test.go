package differcorpus

import (
	"strings"
	"testing"
)

// Review 2026-12-28 wave V: Summary clamped each
// failure direction to Total separately, so a
// hand-built report could render more failures than
// pairs (1 pair, 1 false-equal AND 1 false-different,
// or failures beside 2/2 passed). The two directions
// together cannot exceed Total-Passed.
func TestReview20261228SummaryFailureDirectionsBounded(t *testing.T) {
	summary := Report{
		Total: 1, Passed: 0, FalseEqual: 1, FalseDifferent: 1,
	}.Summary()
	if !strings.Contains(summary, "1 false-equal, 0 false-different") {
		t.Errorf("summary renders impossible failure split:\n%s", summary)
	}
	summary = Report{
		Total: 2, Passed: 2, FalseEqual: 1, FalseDifferent: 1,
	}.Summary()
	if !strings.Contains(summary, "0 false-equal, 0 false-different") {
		t.Errorf("summary renders failures beside all-passed:\n%s", summary)
	}
	// Positive control: a real scored report is
	// unchanged (directions sum to Failed there).
	real := ScoreCorpus()
	if real.Failed != real.FalseEqual+real.FalseDifferent {
		t.Fatalf("corpus report inconsistent: %+v", real)
	}
	if !strings.Contains(real.Summary(), "passed (accuracy") {
		t.Errorf("real summary broken:\n%s", real.Summary())
	}
}
