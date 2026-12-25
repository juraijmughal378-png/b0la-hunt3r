package soft200corpus

// Wave 6 lane AH (2026-12-25): corpus integrity. Validate
// must reject control/format IDs, duplicated inputs under
// a second ID, and expected rules outside the judge
// vocabulary; the built-in corpus stays valid and exact.

import "testing"

func TestLaneAHValidateCorpusIntegrity(t *testing.T) {
	if err := Validate(Corpus()); err != nil {
		t.Fatalf("Validate(Corpus()) = %v, want nil", err)
	}
	base := Corpus()[0]

	ctrl := base
	ctrl.ID = "evil\nforged"
	if err := Validate([]Case{ctrl}); err == nil {
		t.Error("control-character ID accepted")
	}
	bidi := base
	bidi.ID = "evil\u202eforged"
	if err := Validate([]Case{bidi}); err == nil {
		t.Error("bidi-format ID accepted")
	}

	dup := base
	dup.ID = "another-id"
	if err := Validate([]Case{base, dup}); err == nil {
		t.Error("duplicate input under second ID accepted")
	}
	// Same bodies but a different canary is a different input.
	dup.Canary = "canary-abc-123"
	if err := Validate([]Case{base, dup}); err != nil {
		t.Errorf("distinct-canary case rejected: %v", err)
	}

	unknown := base
	unknown.ID = "unknown-rule"
	unknown.Cross.Body = `{"error":"different"}`
	unknown.ExpectedRule = "no_such_rule_xyz"
	if err := Validate([]Case{unknown}); err == nil {
		t.Error("unknown expected rule accepted")
	}
	batch := unknown
	batch.ExpectedRule = "foreign_returned_in_both_positions"
	if err := Validate([]Case{batch}); err == nil {
		t.Error("batch rule accepted as JudgeEnforcement expectation")
	}
}
