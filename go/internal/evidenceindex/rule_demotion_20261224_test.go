package evidenceindex

import (
	"strings"
	"testing"
)

// Lane AY (2026-12-24): a manually built entry claiming
// Valid beside confirmed + a known non-confirming rule
// renders invalid — Markdown already fails closed for
// manual entries carrying secrets or a non-hash marker;
// a relabelled verdict/rule pair is the same class.
func TestMarkdownManualEntryNonConfirmingRuleInvalid(t *testing.T) {
	md := Markdown([]Entry{{
		Dir: "pack-a", Title: "BOLA", Verdict: "confirmed",
		Rule: "graphql_binding_mismatch", Valid: true,
	}})
	if !strings.Contains(md, "- Valid: 0") || !strings.Contains(md, "- Invalid: 1") {
		t.Fatalf("relabelled manual entry counted valid:\n%s", md)
	}
	if !strings.Contains(md, "does not confirm") {
		t.Fatalf("problem not named:\n%s", md)
	}
	// Confirming rule beside confirmed stays valid.
	md = Markdown([]Entry{{
		Dir: "pack-a", Title: "BOLA", Verdict: "confirmed",
		Rule: "canary_marker_match", Valid: true,
	}})
	if !strings.Contains(md, "- Valid: 1") {
		t.Fatalf("confirming manual entry demoted:\n%s", md)
	}
}
