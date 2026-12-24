package negtest

import "testing"

// Lane AY (2026-12-24): generation refuses a finding
// carrying a non-confirmed verdict or a known
// non-confirming rule.
func TestGenerateRefusesNonConfirmingRule(t *testing.T) {
	base := Finding{
		Method: "GET", URLTemplate: "/api/notes/{id}", ObjectID: "1",
		Owner: "alice", Attacker: "bob",
	}
	for _, f := range []Finding{
		func() Finding { f := base; f.Rule = "graphql_binding_mismatch"; return f }(),
		func() Finding { f := base; f.Rule = "shared-baseline"; return f }(),
		func() Finding { f := base; f.Verdict = "INCONCLUSIVE"; return f }(),
		func() Finding { f := base; f.Verdict = "CONFIRMED"; f.Rule = "access_refused"; return f }(),
	} {
		if _, err := Generate([]Finding{f}, Options{}); err == nil {
			t.Errorf("verdict=%q rule=%q generated a suite", f.Verdict, f.Rule)
		}
		if _, err := GenerateWorkflow([]Finding{f}, WorkflowOptions{}); err == nil {
			t.Errorf("verdict=%q rule=%q generated a workflow", f.Verdict, f.Rule)
		}
	}
	for _, f := range []Finding{
		base,
		func() Finding {
			f := base
			f.Verdict = "CONFIRMED"
			f.Rule = "canary_marker_match"
			return f
		}(),
	} {
		if _, err := Generate([]Finding{f}, Options{}); err != nil {
			t.Errorf("verdict=%q rule=%q refused: %v", f.Verdict, f.Rule, err)
		}
	}
}
