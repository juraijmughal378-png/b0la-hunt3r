package soft200corpus

import "testing"

// Review 2026-12-29c: JudgeEnforcement case-folds the
// canary when matching (a case-transformed marker is the
// same marker), so two cases identical except for canary
// case are the same calibration point twice — yet
// Validate's duplicate-input key compared the canary
// case-sensitively (trimming only, the 2026-12-28 fix),
// letting the duplicate double-weight one point in every
// accuracy figure under a second ID.
func TestReview20261229cCanaryCaseDuplicateRejected(t *testing.T) {
	base := Corpus()[0]
	base.Canary = "canary-abc-123"
	for _, canary := range []string{
		"CANARY-ABC-123",
		"Canary-Abc-123",
		"  CANARY-ABC-123  ",
	} {
		dup := base
		dup.ID = "another-id"
		dup.Canary = canary
		if err := Validate([]Case{base, dup}); err == nil {
			t.Errorf("duplicate input with canary %q accepted", canary)
		}
	}
	// Positive controls: a genuinely distinct canary, the
	// same canary against a different cross body, and the
	// built-in corpus all stay valid. A canary whose case
	// changes its distinct-rune count across the judge's
	// weak-entropy floor ("aA1aA1aA" has three distinct
	// runes, its lower-case spelling two) is not the same
	// calibration point and stays valid too.
	dup := base
	dup.ID = "another-id"
	dup.Canary = "canary-xyz-789"
	if err := Validate([]Case{base, dup}); err != nil {
		t.Errorf("distinct-canary case rejected: %v", err)
	}
	dup.Canary = "CANARY-ABC-123"
	dup.Cross.Body = `{"error":"different"}`
	if err := Validate([]Case{base, dup}); err != nil {
		t.Errorf("different-cross case rejected: %v", err)
	}
	weak := base
	weak.Canary = "aa1aa1aa"
	stronger := base
	stronger.ID = "another-id"
	stronger.Canary = "aA1aA1aA"
	if err := Validate([]Case{weak, stronger}); err != nil {
		t.Errorf("entropy-distinct canary case rejected: %v", err)
	}
	if err := Validate(Corpus()); err != nil {
		t.Errorf("Validate(Corpus()) = %v, want nil", err)
	}
}
