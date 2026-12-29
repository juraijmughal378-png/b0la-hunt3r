package soft200

import "testing"

// Third pass 2026-12-29c: numeric/string truthy sharing
// declarations (public:1, isPublic:"yes") did not
// downgrade the canary proof although public:true and
// public:"true" do — a declared-public object read as a
// manufactured bypass.
func TestReview20261229cTruthyDeclarationDowngrades(t *testing.T) {
	canary := "canary-7f3a9b2c-private-marker"
	owner := Response{Status: 200, Body: `{"id":42,"note":"` + canary + `"}`}
	for name, body := range map[string]string{
		"public 1":       `{"note":"` + canary + `","public":1}`,
		"isPublic yes":   `{"note":"` + canary + `","isPublic":"yes"}`,
		"shared 1":       `{"note":"` + canary + `","shared":1}`,
		"is_shared yes":  `{"note":"` + canary + `","is_shared":"yes"}`,
		"public string1": `{"note":"` + canary + `","public":"1"}`,
	} {
		r := JudgeEnforcement(Input{Owner: owner,
			Cross: Response{Status: 200, Body: body}, Canary: canary})
		if r.Verdict != Inconclusive || r.Rule != RuleCanaryDeclaredPublic {
			t.Errorf("%s: verdict %s (%s), want inconclusive declared-public",
				name, r.Verdict, r.Rule)
		}
	}
	// Controls: falsy declarations stay proof.
	for name, body := range map[string]string{
		"public 0":       `{"note":"` + canary + `","public":0}`,
		"isPublic no":    `{"note":"` + canary + `","isPublic":"no"}`,
		"public string0": `{"note":"` + canary + `","public":"0"}`,
	} {
		r := JudgeEnforcement(Input{Owner: owner,
			Cross: Response{Status: 200, Body: body}, Canary: canary})
		if r.Verdict != Bypassed {
			t.Errorf("%s: verdict %s (%s), want bypassed", name, r.Verdict, r.Rule)
		}
	}
}
