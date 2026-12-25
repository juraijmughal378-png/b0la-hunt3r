package negtest

import "testing"

// Wave4 lane U 2026-12-25: foldRuleDisguise (wave3 lane P)
// folded / \ : ; , | and Unicode spaces, but a
// non-confirming rule punctuated any other way —
// "shared+baseline", "shared—baseline", "(shared_baseline)",
// "shared_baseline!" — still generated a negative suite for
// a downgraded finding. Punctuation between the words of a
// known rule name is a separator however it is spelled;
// free-text rules must still bind nothing.
func TestWave4LaneUPunctuationDisguisedRuleRefused(t *testing.T) {
	base := Finding{Method: "GET", URLTemplate: "/api/notes/{id}",
		ObjectID: "1", Owner: "alice", Attacker: "bob",
		Verdict: "CONFIRMED"}
	for _, rule := range []string{
		"shared+baseline", "shared—baseline", "shared–baseline",
		"shared−baseline", "shared~baseline", "shared#baseline",
		"shared·baseline", "shared•baseline", "shared@baseline",
		"shared*baseline", "shared?baseline", "shared&baseline",
		"shared=baseline", "shared'baseline", `shared"baseline`,
		"shared(baseline)", "(shared_baseline)", "shared_baseline!",
		"shared[baseline]", "shared{baseline}", "shared<baseline>",
		"access/refused", "function—refused",
	} {
		f := base
		f.Rule = rule
		if _, err := Generate([]Finding{f}, Options{}); err == nil {
			t.Errorf("rule %q generated a suite", rule)
		}
		if _, err := GenerateWorkflow([]Finding{f}, WorkflowOptions{}); err == nil {
			t.Errorf("rule %q generated a workflow", rule)
		}
	}
	for _, rule := range []string{
		"canary_marker_match", "operator prose",
		"shared baseline was checked", "not_shared_baseline", "",
	} {
		f := base
		f.Rule = rule
		if _, err := Generate([]Finding{f}, Options{}); err != nil {
			t.Errorf("rule %q refused: %v", rule, err)
		}
	}
}
