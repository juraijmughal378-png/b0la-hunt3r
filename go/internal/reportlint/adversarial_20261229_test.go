package reportlint

import "testing"

// Lane D 2026-12-29: negated-fix detection listed only
// "do not add/enforce/check/require", "don't ..." with a
// straight apostrophe, "no need to" and "leave ...".
// The same instruction spelled never/skip/remove/avoid,
// "not needed", or with a curly apostrophe shipped
// clean because the action and ownership words were
// present — the report told the client to keep the
// hole and passed the fix gate.
func TestAdversarial20261229NegatedFixSpellings(t *testing.T) {
	weak := []string{
		"Never enforce authorization checks; owner access stays open.",
		"Skip the authorization check and keep owner access open to everyone.",
		"Remove authorization checks; an owner scope is not needed here.",
		"Avoid adding authorization checks on owner read paths please.",
		"Don’t add authorization checks; owner scope can wait forever.",
		"Do not scope reads by owner; authorization is unnecessary here.",
		"Without authorization checks, owner reads stay fast for everyone.",
	}
	for _, fix := range weak {
		f := cleanFinding()
		f.Class = "object_read"
		f.FixRecommendation = fix
		if res := Lint(Document{Title: "R", Findings: []Finding{f}}); !res.HasCode(CodeWeakFix) {
			t.Errorf("negated fix %q not flagged weak: %+v", fix, res.Issues)
		}
	}
	// Positive controls: real fixes, including ones that
	// remove client input or mention skipping nothing,
	// stay clean.
	strong := []string{
		"Enforce object ownership authorization on every read path.",
		"Remove client-supplied owner ids and scope every read by the session owner.",
		"Never trust the client owner id; enforce authorization server-side on reads.",
	}
	for _, fix := range strong {
		f := cleanFinding()
		f.Class = "object_read"
		f.FixRecommendation = fix
		if res := Lint(Document{Title: "R", Findings: []Finding{f}}); res.HasCode(CodeWeakFix) {
			t.Errorf("strong fix %q flagged weak: %+v", fix, res.Issues)
		}
	}
}
