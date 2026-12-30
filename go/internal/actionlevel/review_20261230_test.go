package actionlevel

import (
	"strings"
	"testing"
)

// Review 2026-12-30 (lane Z wave3): a refused verdict
// whose own counts record only some cross writes refused
// (and none succeeded) is inconclusive evidence, not
// "every one refused". Zero refusals stays the unset
// hand-built case pinned by earlier coverage.
func TestReview20261230DetailPartialRefusalHonesty(t *testing.T) {
	f := Family{Template: "/api/docs/{id}",
		Verdict:     VerdictCrossWriteRefused,
		CrossWrites: 2, CrossWriteRefusals: 1}
	d := f.Detail()
	if strings.Contains(d, "every one refused") ||
		!strings.Contains(d, "not every one was refused") {
		t.Fatalf("partial-refusal Detail overclaims: %s", d)
	}
	// Positive control: all cross writes refused still
	// claims a check exists.
	f.CrossWriteRefusals = 2
	if d := f.Detail(); !strings.Contains(d, "every one refused") {
		t.Fatalf("consistent refused Detail suppressed: %s", d)
	}
}
