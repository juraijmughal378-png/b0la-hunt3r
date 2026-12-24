package packnegtest

import (
	"slices"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Lane AF (2026-12-24): the confirming/non-confirming
// rule sets were hand-duplicated in proofcontract and
// packnegtest and drifted twice in one day. They now
// live once in proofcontract (rules.go). This parity
// test walks the FULL shared list and asserts both
// surfaces agree on every rule, so a future rule added
// to the set is automatically checked on both sides —
// and neither side can quietly grow a private copy
// again without this test noticing the disagreement.
func TestRuleSetsParityAcrossSurfaces(t *testing.T) {
	confirming := proofcontract.ConfirmingRuleNames()
	nonConfirming := proofcontract.NonConfirmingRuleNames()
	if len(confirming) == 0 || len(nonConfirming) == 0 {
		t.Fatalf("shared rule sets empty: confirming=%v nonConfirming=%v",
			confirming, nonConfirming)
	}
	// Sorted, duplicate-free, disjoint, plain snake_case:
	// the names are quoted in problems and skip reasons,
	// so their shape is part of the contract.
	seen := map[string]string{}
	for side, names := range map[string][]string{
		"confirming": confirming, "non-confirming": nonConfirming,
	} {
		if !slices.IsSorted(names) {
			t.Errorf("%s names not sorted: %v", side, names)
		}
		for _, name := range names {
			if prev, dup := seen[name]; dup {
				t.Errorf("rule %s in both %s and %s sets", name, prev, side)
			}
			seen[name] = side
			for _, r := range name {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
					t.Errorf("rule %q is not plain snake_case", name)
					break
				}
			}
		}
	}
	// The returned slices are copies: mutating one must
	// not corrupt the shared set.
	confirming[0] = "mutated_by_test"
	if proofcontract.IsConfirmingRule("mutated_by_test") ||
		proofcontract.ConfirmingRuleNames()[0] == "mutated_by_test" {
		t.Fatal("ConfirmingRuleNames does not return a copy")
	}
	confirming = proofcontract.ConfirmingRuleNames()

	ruleProblems := func(pack proofcontract.Pack, substr string) bool {
		for _, p := range proofcontract.Validate(pack).Problems {
			if strings.Contains(p, substr) {
				return true
			}
		}
		return false
	}

	// Every non-confirming rule: beside CONFIRMED it is a
	// contradictory record on BOTH surfaces (packnegtest
	// refuses to pin, proofcontract flags the pack);
	// honestly reported as inconclusive it raises no
	// rule-side problem. shared_baseline takes
	// packnegtest's more specific shared-downgraded
	// branch, checked first in convertOne.
	for _, rule := range nonConfirming {
		if !proofcontract.IsNonConfirmingRule(rule) ||
			proofcontract.IsConfirmingRule(rule) {
			t.Errorf("rule %s: membership helpers disagree with name list", rule)
		}
		in := confirmed()
		in.Rule = rule
		res := Convert([]PackFinding{in})
		if len(res.Findings) != 0 || len(res.Skipped) != 1 {
			t.Errorf("rule %s: packnegtest findings=%d skipped=%+v, want 0/1",
				rule, len(res.Findings), res.Skipped)
			continue
		}
		reason := res.Skipped[0].Reason
		if !strings.Contains(reason, "(rule: "+rule+")") ||
			!(strings.Contains(reason, "inconsistent record") ||
				strings.Contains(reason, "shared-downgraded")) {
			t.Errorf("rule %s: skip reason %q, want refusal naming the rule",
				rule, reason)
		}
		pack := confirmedPack().Contract
		pack.Oracle.Rule = rule
		if !ruleProblems(pack, "does not confirm a finding") {
			t.Errorf("rule %s: proofcontract did not flag confirmed pack", rule)
		}
		pack.Oracle.Verdict = proofcontract.VerdictInconclusive
		if ruleProblems(pack, "confirm") && ruleProblems(pack, rule) {
			t.Errorf("rule %s inconclusive: unexpected rule-side problem", rule)
		}
	}

	// Every confirming rule: converts in packnegtest, and
	// beside a refused verdict proofcontract flags the
	// buried finding.
	for _, rule := range confirming {
		if !proofcontract.IsConfirmingRule(rule) ||
			proofcontract.IsNonConfirmingRule(rule) {
			t.Errorf("rule %s: membership helpers disagree with name list", rule)
		}
		in := confirmed()
		in.Rule = rule
		res := Convert([]PackFinding{in})
		if len(res.Findings) != 1 || len(res.Skipped) != 0 {
			t.Errorf("rule %s: packnegtest findings=%d skipped=%+v, want 1/0",
				rule, len(res.Findings), res.Skipped)
		}
		pack := confirmedPack().Contract
		pack.Oracle.Rule = rule
		pack.Oracle.Verdict = proofcontract.VerdictRefused
		if !ruleProblems(pack, "confirms a finding") {
			t.Errorf("rule %s: proofcontract did not flag refused pack", rule)
		}
	}

	// Unknown rules stay free text on both surfaces: a
	// future confirming rule is not blocked, and the
	// name is withheld from log-bound skip reasons.
	const unknown = "some_future_rule_2099"
	if proofcontract.IsConfirmingRule(unknown) ||
		proofcontract.IsNonConfirmingRule(unknown) {
		t.Fatalf("unknown rule %s unexpectedly in shared sets", unknown)
	}
	in := confirmed()
	in.Rule = unknown
	if res := Convert([]PackFinding{in}); len(res.Findings) != 1 {
		t.Errorf("unknown rule: packnegtest findings=%d skipped=%+v, want convert",
			len(res.Findings), res.Skipped)
	}
	if got := skipReason("verdict INCONCLUSIVE", unknown); !strings.Contains(
		got, "[withheld: not a known rule name]") {
		t.Errorf("unknown rule skip reason %q, want withheld", got)
	}
	pack := confirmedPack().Contract
	pack.Oracle.Rule = unknown
	if ruleProblems(pack, "confirm") && ruleProblems(pack, unknown) {
		t.Errorf("unknown rule: proofcontract raised a rule-side problem")
	}
	// Case/padding variants of a known rule still bind:
	// normalisation is the caller's job and both callers
	// do it.
	in = confirmed()
	in.Rule = "  Systematic_Refusal "
	if res := Convert([]PackFinding{in}); len(res.Findings) != 0 {
		t.Errorf("systematic_refusal variant converted: %+v", res.Findings)
	}
}
