package soft200

import "testing"

// Lane CE (2026-12-30), third pass: folded-key collisions
// in the declared-public served-object check. Root fields
// were already judged per original key (2026-12-29b), but
// the wrapper payload was picked from a folded map built
// in map-iteration order, so {"data":private,"DATA":public}
// flipped between bypassed and inconclusive run to run —
// a manufactured bypass whenever the private spelling won
// the fold. The same folded map decided error-envelope
// status, so {"error":"forbidden","Error":null} beside a
// public declaration flipped the same way. Every spelling
// must be judged; a conflicting error spelling means the
// object cannot be called a refusal envelope, so the
// public declaration downgrades.
func TestLaneCEFoldedWrapperCollisionDowngrades(t *testing.T) {
	canary := "canary-7f3a9b2c-private-marker"
	owner := Response{Status: 200, Body: `{"id":42,"note":"` + canary + `"}`}
	for name, body := range map[string]string{
		"data private DATA public": `{"note":"` + canary +
			`","data":{"id":42,"visibility":"private"},"DATA":{"id":42,"visibility":"public"}}`,
		"items private ITEMS public": `{"note":"` + canary +
			`","items":[{"id":42,"visibility":"private"}],"ITEMS":[{"id":42,"visibility":"public"}]}`,
		"error conflicting beside public": `{"note":"` + canary +
			`","error":"forbidden","Error":null,"visibility":"public"}`,
		"success conflicting beside public": `{"note":"` + canary +
			`","success":false,"Success":true,"visibility":"public"}`,
	} {
		// Map order is randomised per iteration: repeat so
		// a fold-order-dependent verdict cannot pass by luck.
		for i := 0; i < 64; i++ {
			r := JudgeEnforcement(Input{Owner: owner,
				Cross: Response{Status: 200, Body: body}, Canary: canary})
			if r.Verdict != Inconclusive || r.Rule != RuleCanaryDeclaredPublic {
				t.Fatalf("%s iter %d: verdict %s (%s), want inconclusive declared-public",
					name, i, r.Verdict, r.Rule)
			}
		}
	}
	// Positive controls: every spelling private, and an
	// unambiguous error envelope echoing the canary beside
	// a public flag, stay proof.
	for name, body := range map[string]string{
		"data and DATA private": `{"note":"` + canary +
			`","data":{"id":42,"visibility":"private"},"DATA":{"id":42,"visibility":"private"}}`,
		"error envelope public flag": `{"note":"` + canary +
			`","error":"forbidden","visibility":"public"}`,
		"success false envelope": `{"note":"` + canary +
			`","success":false,"visibility":"public"}`,
	} {
		for i := 0; i < 64; i++ {
			r := JudgeEnforcement(Input{Owner: owner,
				Cross: Response{Status: 200, Body: body}, Canary: canary})
			if r.Verdict != Bypassed {
				t.Fatalf("%s iter %d: verdict %s (%s), want bypassed",
					name, i, r.Verdict, r.Rule)
			}
		}
	}
}
