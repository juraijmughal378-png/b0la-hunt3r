package proofcontract

import "testing"

// Lane AY (2026-12-24): a known non-confirming rule in a
// separator spelling must bind exactly like the canonical
// spelling — "graphql-binding-mismatch" beside confirmed
// is the same relabelled pack as the underscore form.
func TestValidateRuleSeparatorSpellingBinds(t *testing.T) {
	for _, rule := range []string{
		"graphql-binding-mismatch",
		"GraphQL Binding Mismatch",
		"shared-baseline",
		"function.binding.unbound",
	} {
		p := validPack()
		p.Oracle.Verdict = VerdictConfirmed
		p.Oracle.Rule = rule
		if res := Validate(p); res.Valid {
			t.Errorf("rule %q beside confirmed validated; want invalid", rule)
		}
	}
	// Unknown free-text rules still bind nothing.
	p := validPack()
	p.Oracle.Verdict = VerdictConfirmed
	p.Oracle.Rule = "operator prose rule"
	if res := Validate(p); !res.Valid {
		t.Errorf("unknown free-text rule rejected: %v", res.Problems)
	}
}
