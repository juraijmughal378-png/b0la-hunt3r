package soft200

import "testing"

// Fourth pass 2026-12-29d: declared-public spellings the
// truthy pass missed — numeric 1.00/1e0, string "on", and
// visibility/accessLevel/privacy fields naming a public
// or anyone-with-link audience — read as a manufactured
// bypass although public:true downgrades.
func TestReview20261229dDeclaredPublicSpellingsDowngrade(t *testing.T) {
	canary := "canary-7f3a9b2c-private-marker"
	owner := Response{Status: 200, Body: `{"id":42,"note":"` + canary + `"}`}
	for name, body := range map[string]string{
		"public 1.00":        `{"note":"` + canary + `","public":1.00}`,
		"public 1e0":         `{"note":"` + canary + `","public":1e0}`,
		"isPublic on":        `{"note":"` + canary + `","isPublic":"on"}`,
		"accessLevel public": `{"note":"` + canary + `","accessLevel":"public"}`,
		"privacy public":     `{"note":"` + canary + `","privacy":"public"}`,
		"visibility link":    `{"note":"` + canary + `","visibility":"anyone_with_link"}`,
		"visibility world":   `{"note":"` + canary + `","visibility":"world"}`,
	} {
		r := JudgeEnforcement(Input{Owner: owner,
			Cross: Response{Status: 200, Body: body}, Canary: canary})
		if r.Verdict != Inconclusive || r.Rule != RuleCanaryDeclaredPublic {
			t.Errorf("%s: verdict %s (%s), want inconclusive declared-public",
				name, r.Verdict, r.Rule)
		}
	}
	for name, body := range map[string]string{
		"public 0.00":          `{"note":"` + canary + `","public":0.00}`,
		"isPublic off":         `{"note":"` + canary + `","isPublic":"off"}`,
		"accessLevel owner":    `{"note":"` + canary + `","accessLevel":"owner"}`,
		"privacy private":      `{"note":"` + canary + `","privacy":"private"}`,
		"visibility unlistedx": `{"note":"` + canary + `","visibility":"unlistedx"}`,
	} {
		r := JudgeEnforcement(Input{Owner: owner,
			Cross: Response{Status: 200, Body: body}, Canary: canary})
		if r.Verdict != Bypassed {
			t.Errorf("%s: verdict %s (%s), want bypassed", name, r.Verdict, r.Rule)
		}
	}
}
