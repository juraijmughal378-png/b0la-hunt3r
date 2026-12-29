package soft200corpus

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/soft200"
)

// Review 2026-12-29: the judge gained
// RuleCanaryDeclaredPublic (a strong canary match in a
// declared-public object is inconclusive, not proof),
// but knownRules — documented as the closed
// JudgeEnforcement rule vocabulary — never learned it.
// A correctly labelled case for the new rule therefore
// failed Validate as an "unknown expected rule", and the
// built-in corpus carried no case calibrating the rule
// at all, so a regression in it would score perfect.
func TestReview20261229DeclaredPublicCanaryRuleCalibrated(t *testing.T) {
	public := Case{
		ID:     "canary-declared-public-fixture",
		Family: FamilyCanaryProof,
		Owner: soft200.Response{Status: 200,
			Body: `{"id":42,"note":"canary-abc-123","is_public":true}`},
		Cross: soft200.Response{Status: 200,
			Body: `{"id":42,"note":"canary-abc-123","is_public":true}`},
		Canary:          "canary-abc-123",
		ExpectedVerdict: soft200.Inconclusive,
		ExpectedRule:    soft200.RuleCanaryDeclaredPublic,
	}
	if err := Validate([]Case{public}); err != nil {
		t.Errorf("Validate(declared-public canary case) = %v, want nil", err)
	}
	if rep := ScoreCases([]Case{public}); rep.Correct != 1 || len(rep.Mismatches) != 0 {
		t.Errorf("ScoreCases(declared-public) = %+v, want 1 correct, no mismatches", rep)
	}
	// The built-in corpus itself must calibrate the rule.
	found := false
	for _, c := range Corpus() {
		if c.ExpectedRule == soft200.RuleCanaryDeclaredPublic {
			found = true
		}
	}
	if !found {
		t.Error("Corpus has no case with ExpectedRule canary_in_declared_public_object")
	}
	if err := Validate(Corpus()); err != nil {
		t.Errorf("Validate(Corpus()) = %v, want nil", err)
	}
	// Positive controls: a private-object canary match
	// still validates and scores as proof, and rules
	// outside the JudgeEnforcement vocabulary (a batch
	// rule, a typo) are still rejected.
	private := public
	private.ID = "canary-private-fixture"
	private.Owner.Body = `{"id":42,"note":"canary-abc-123","is_public":false}`
	private.Cross.Body = private.Owner.Body
	private.ExpectedVerdict = soft200.Bypassed
	private.ExpectedRule = soft200.RuleCanaryMarker
	if err := Validate([]Case{private}); err != nil {
		t.Errorf("Validate(private canary case) = %v, want nil", err)
	}
	if rep := ScoreCases([]Case{private}); rep.Correct != 1 {
		t.Errorf("ScoreCases(private canary) = %+v, want 1 correct", rep)
	}
	for _, rule := range []string{soft200.RuleBatchFirstOnly, "canary_in_public_object"} {
		bad := public
		bad.ExpectedRule = rule
		if err := Validate([]Case{bad}); err == nil {
			t.Errorf("Validate accepted out-of-vocabulary rule %q", rule)
		}
	}
}
