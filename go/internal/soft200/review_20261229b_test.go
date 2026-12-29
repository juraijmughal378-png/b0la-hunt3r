package soft200

import "testing"

// Review 2026-12-29b (lane AA): duplicate declaration
// fields — an exact duplicate ("public":true then false)
// and folded duplicates (is_public / isPublic) — read as
// private although one spelling declares the object
// public; parsers disagree on duplicates, so the canary
// proof must downgrade, never manufacture a bypass.
func TestReview20261229bDuplicateDeclarationDowngrades(t *testing.T) {
	canary := "canary-7f3a9b2c-private-marker"
	owner := Response{Status: 200, Body: `{"id":42,"note":"` + canary + `"}`}
	for name, body := range map[string]string{
		"exact duplicate":  `{"note":"` + canary + `","public":true,"public":false}`,
		"folded duplicate": `{"note":"` + canary + `","is_public":true,"isPublic":false}`,
		"shared duplicate": `{"note":"` + canary + `","shared":true,"shared":false}`,
	} {
		r := JudgeEnforcement(Input{Owner: owner,
			Cross: Response{Status: 200, Body: body}, Canary: canary})
		if r.Verdict != Inconclusive || r.Rule != RuleCanaryDeclaredPublic {
			t.Errorf("%s: verdict %s (%s), want inconclusive declared-public",
				name, r.Verdict, r.Rule)
		}
	}
	// Positive control: a single private declaration and an
	// unrelated duplicate field stay proof.
	for name, body := range map[string]string{
		"private":        `{"note":"` + canary + `","public":false}`,
		"unrelated dup":  `{"note":"` + canary + `","id":42,"id":42}`,
		"folded private": `{"note":"` + canary + `","is_public":false,"isPublic":false}`,
	} {
		r := JudgeEnforcement(Input{Owner: owner,
			Cross: Response{Status: 200, Body: body}, Canary: canary})
		if r.Verdict != Bypassed {
			t.Errorf("%s: verdict %s (%s), want bypassed", name, r.Verdict, r.Rule)
		}
	}
}
