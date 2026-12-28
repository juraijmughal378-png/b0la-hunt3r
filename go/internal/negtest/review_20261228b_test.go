package negtest

import "testing"

// Review 2026-12-28 second pass: blank filler runes that
// are not format characters (Hangul fillers U+115F,
// U+1160, U+3164, U+FFA0; braille blank U+2800) slipped
// isInvisibleRune, so "acce<filler>ss_refused" generated
// a suite pinning a downgraded finding though it renders
// as access_refused. Same hole as bolataxonomy.
func TestReview20261228bBlankFillerRuleRefused(t *testing.T) {
	base := Finding{Method: "GET", URLTemplate: "/api/notes/{id}",
		ObjectID: "1", Owner: "alice", Attacker: "bob",
		Verdict: "CONFIRMED"}
	for _, rule := range []string{
		"acce\u115fss_refused",
		"acce\u1160ss_refused",
		"acce\u3164ss_refused",
		"acce\uffa0ss_refused",
		"acce\u2800ss_refused",
		"shared_base\u3164line",
		"shared\u3164baseline",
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
	// Positive controls.
	for _, rule := range []string{
		"canary_marker_match", "canary_marker_mat\u3164ch",
		"operator prose", "accessx_refused", "",
	} {
		f := base
		f.Rule = rule
		if _, err := Generate([]Finding{f}, Options{}); err != nil {
			t.Errorf("rule %q refused: %v", rule, err)
		}
	}
}
