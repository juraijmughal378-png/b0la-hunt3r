package packnegtest

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Lane AC (2026-12-24): the binding/proof downgrade rules
// added with bound second runs (REST object/request,
// GraphQL, BFLA function, proof value) must surface as
// known non-confirming rules everywhere a rule name is
// interpreted, not as unknown free text. Beside CONFIRMED
// they are a contradictory record: proofcontract must flag
// the pack and packnegtest must refuse to pin a hole from
// it, naming the rule in the skip reason.
func TestBindingRulesAreKnownNonConfirming(t *testing.T) {
	rules := []string{
		"object_binding_mismatch", "object_binding_unbound",
		"request_binding_mismatch", "request_binding_unbound",
		"graphql_binding_mismatch", "graphql_binding_unbound",
		"function_binding_mismatch", "function_binding_unbound",
		"proof_value_mismatch", "proof_value_unbound",
	}
	for _, rule := range rules {
		in := confirmed()
		in.Rule = rule
		res := Convert([]PackFinding{in})
		if len(res.Findings) != 0 || len(res.Skipped) != 1 {
			t.Fatalf("rule %s: findings=%d skipped=%+v, want 0/1",
				rule, len(res.Findings), res.Skipped)
		}
		if !strings.Contains(res.Skipped[0].Reason, "inconsistent record") ||
			!strings.Contains(res.Skipped[0].Reason, "(rule: "+rule+")") {
			t.Fatalf("rule %s: skip reason %q, want inconsistent record naming the rule",
				rule, res.Skipped[0].Reason)
		}

		pack := confirmedPack().Contract
		pack.Oracle.Rule = rule
		found := false
		for _, p := range proofcontract.Validate(pack).Problems {
			if strings.Contains(p, "does not confirm a finding") {
				found = true
			}
		}
		if !found {
			t.Fatalf("rule %s: proofcontract did not flag confirmed pack", rule)
		}
	}
	// Honestly reported, the same rules stay valid on the
	// non-confirmed side (no problem about the rule side).
	for _, rule := range rules {
		pack := confirmedPack().Contract
		pack.Oracle.Verdict = proofcontract.VerdictInconclusive
		pack.Oracle.Rule = rule
		for _, p := range proofcontract.Validate(pack).Problems {
			if strings.Contains(p, "confirm") && strings.Contains(p, rule) {
				t.Fatalf("rule %s inconclusive: unexpected problem %q", rule, p)
			}
		}
	}
}
