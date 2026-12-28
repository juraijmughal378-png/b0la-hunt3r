package soft200

import "testing"

// Review 2026-12-28b (wave AD): the canary proof returned
// Bypassed before the declared-public/shared downgrade
// that identical-body proof already honours, so a canary
// inside an object that declares itself public (or shared
// with someone the cross identity may be) manufactured a
// bypass from legitimate access. The downgrade is scoped
// to the served object itself (root / envelope payload /
// root array element): a public sub-object beside a
// private canary, or a public flag riding in an error
// envelope that echoes the canary, must not launder a
// real leak into inconclusive.
func TestReview20261228bCanaryDeclaredPublicDecision(t *testing.T) {
	const canary = "canary-9f27-private-marker"
	private := `{"id":42,"note":"` + canary + `","email":"alice@example.test"}`
	declared := map[string][2]string{
		"both public": {
			`{"id":42,"note":"` + canary + `","is_public":true}`,
			`{"id":42,"note":"` + canary + `","is_public":true}`,
		},
		"cross public, owner silent": {
			private,
			`{"id":42,"note":"` + canary + `","visibility":"public"}`,
		},
		"shared_with": {
			private,
			`{"id":42,"note":"` + canary + `","shared_with":["bob"]}`,
		},
		"envelope payload public": {
			private,
			`{"data":{"id":42,"note":"` + canary + `","is_public":true}}`,
		},
		"root array element public": {
			private,
			`[{"id":42,"note":"` + canary + `","is_public":true}]`,
		},
	}
	for name, bodies := range declared {
		got := judge(200, bodies[0], 200, bodies[1], canary)
		if got.Verdict != Inconclusive {
			t.Errorf("%s: canary in declared-public object judged %s/%s (%q), want inconclusive",
				name, got.Verdict, got.Rule, got.Reason)
		}
	}

	// Positive controls: the canary still proves a bypass
	// when the served object does not declare itself
	// public/shared.
	loud := map[string]string{
		"private":            private,
		"visibility private": `{"id":42,"note":"` + canary + `","visibility":"private"}`,
		"is_public false":    `{"id":42,"note":"` + canary + `","is_public":false}`,
		"shared_with empty":  `{"id":42,"note":"` + canary + `","shared_with":[]}`,
		// A public sub-object beside the private canary
		// does not make the canary object public.
		"nested public sibling": `{"id":42,"note":"` + canary + `","related":{"is_public":true}}`,
		// A public flag in an error envelope echoing the
		// canary is not a served public object.
		"error envelope echo": `{"error":"access denied to ` + canary + `","is_public":true}`,
	}
	for name, cross := range loud {
		got := judge(200, private, 200, cross, canary)
		if got.Verdict != Bypassed || got.Rule != RuleCanaryMarker {
			t.Errorf("%s: canary judged %s/%s (%q), want bypassed/%s",
				name, got.Verdict, got.Rule, got.Reason, RuleCanaryMarker)
		}
	}
}
