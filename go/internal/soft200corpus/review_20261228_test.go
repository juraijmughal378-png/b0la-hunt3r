package soft200corpus

import "testing"

// Review 2026-12-28 wave V: JudgeEnforcement trims
// the canary before judging, so a duplicate input
// whose canary differs only by surrounding space is
// the same calibration point twice — Validate's
// duplicate key must trim it too (as it already does
// for IDs).
func TestReview20261228ValidateTrimsCanaryDuplicate(t *testing.T) {
	base := Corpus()[0]
	base.Canary = "canary-abc-123"
	dup := base
	dup.ID = "another-id"
	dup.Canary = "  canary-abc-123  "
	if err := Validate([]Case{base, dup}); err == nil {
		t.Error("duplicate input with space-padded canary accepted")
	}
	// Positive controls: distinct canary and the
	// built-in corpus stay valid.
	dup.Canary = "canary-xyz-789"
	if err := Validate([]Case{base, dup}); err != nil {
		t.Errorf("distinct-canary case rejected: %v", err)
	}
	if err := Validate(Corpus()); err != nil {
		t.Errorf("Validate(Corpus()) = %v, want nil", err)
	}
}
