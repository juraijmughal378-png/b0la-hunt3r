package reportlint

import "testing"

// Lane H 2026-12-25: disguised non-confirming rules beside
// CONFIRMED passed the gate; invisible-only fix/identity
// fields counted as present; a content-free or wrong-class
// fix shipped clean.
func TestLaneHDisguisedRuleVerdictBinding(t *testing.T) {
	nonConfirming := []string{
		"graphql\u00a0binding\u00a0mismatch",
		"graphql\u2003binding\u2003mismatch",
		"ｇｒａｐｈｑｌ＿ｂｉｎｄｉｎｇ＿ｍｉｓｍａｔｃｈ",
		"graphql/binding/mismatch",
		"graphql:binding:mismatch",
		"graphql\u200bbinding_mismatch",
		"graphql\ufe0fbinding_mismatch",
		"shared\u00a0baseline",
		"access\u2010refused",
		"аccess_refused", // Cyrillic а
	}
	for _, rule := range nonConfirming {
		res := Lint(Document{Title: "R",
			Findings: []Finding{honestyFinding("CONFIRMED", rule)}})
		if res.Pass() || !res.HasCode(CodeNonConfirmingRuleConfirmed) {
			t.Errorf("CONFIRMED + disguised rule %q pass=%v issues=%+v",
				rule, res.Pass(), res.Issues)
		}
		// Same rule beside NOT_CONFIRMED is consistent.
		res = Lint(Document{Title: "R",
			Findings: []Finding{honestyFinding("NOT_CONFIRMED", rule)}})
		if res.HasCode(CodeNonConfirmingRuleConfirmed) ||
			res.HasCode(CodeConfirmingRuleNotConfirmed) {
			t.Errorf("NOT_CONFIRMED + rule %q flagged: %+v", rule, res.Issues)
		}
	}
	// Disguised confirming rule buried under NOT_CONFIRMED.
	res := Lint(Document{Title: "R", Findings: []Finding{
		honestyFinding("NOT_CONFIRMED", "canary\u00a0marker\u00a0match")}})
	if res.Pass() || !res.HasCode(CodeConfirmingRuleNotConfirmed) {
		t.Errorf("buried disguised confirming rule pass=%v issues=%+v",
			res.Pass(), res.Issues)
	}
	// Disguised verdicts fail closed as unknown, never count.
	for _, verdict := range []string{
		"CONFIRMED\u200b", "ＣＯＮＦＩＲＭＥＤ", "NOT\u00a0CONFIRMED", "CONFIRMED.",
	} {
		res := Lint(Document{Title: "R",
			Findings: []Finding{honestyFinding(verdict, "access_refused")}})
		if res.Pass() || !res.HasCode(CodeUnknownVerdict) {
			t.Errorf("disguised verdict %q pass=%v issues=%+v",
				verdict, res.Pass(), res.Issues)
		}
	}
}

func TestLaneHInvisibleFieldsAndFixPresence(t *testing.T) {
	zw := ""
	for i := 0; i < 21; i++ {
		zw += "\u200b"
	}
	f := honestyFinding("CONFIRMED", "canary_marker_match")
	f.FixRecommendation = zw
	res := Lint(Document{Title: "R", Findings: []Finding{f}})
	if res.Pass() || !res.HasCode(CodeMissingFix) {
		t.Errorf("invisible-only fix pass=%v issues=%+v", res.Pass(), res.Issues)
	}

	f = honestyFinding("CONFIRMED", "canary_marker_match")
	f.OwnerIdentity = "\u200b"
	res = Lint(Document{Title: "R", Findings: []Finding{f}})
	if !res.HasCode(CodeMissingIdentities) {
		t.Errorf("invisible-only owner issues=%+v", res.Issues)
	}

	// Fullwidth spelling of the attacker is the same identity.
	f = honestyFinding("CONFIRMED", "canary_marker_match")
	f.OwnerIdentity = "ａｌｉｃｅ"
	f.AttackerIdentity = "alice"
	res = Lint(Document{Title: "R", Findings: []Finding{f}})
	if !res.HasCode(CodeSameIdentity) {
		t.Errorf("fullwidth same identity issues=%+v", res.Issues)
	}

	// Content-free and wrong-class fixes warn; a class-
	// appropriate fix stays clean for every class.
	for _, tc := range []struct {
		class, fix string
		weak       bool
	}{
		{"object_delete", "Fix it properly please now ok thanks", true},
		{"function_level", "Check ownership on every read request please", true},
		{"object_delete", "Scope the delete by owner and return 404 for non-owned objects.", false},
		{"object_write", "Scope the update by tenant server-side; ignore client owner ids.", false},
		{"object_read", "Enforce object ownership authorization on every read path.", false},
		{"function_level", "Require the admin role server-side; deny by default for other roles.", false},
	} {
		f = honestyFinding("CONFIRMED", "canary_marker_match")
		f.Class = tc.class
		f.FixRecommendation = tc.fix
		res = Lint(Document{Title: "R", Findings: []Finding{f}})
		if got := res.HasCode(CodeWeakFix); got != tc.weak {
			t.Errorf("class %q fix %q weak=%v want %v issues=%+v",
				tc.class, tc.fix, got, tc.weak, res.Issues)
		}
		if !res.Pass() {
			t.Errorf("class %q fix %q should pass gate: %+v", tc.class, tc.fix, res.Issues)
		}
	}
}
