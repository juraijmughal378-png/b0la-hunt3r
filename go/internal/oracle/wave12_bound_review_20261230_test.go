package oracle

import "testing"

// Wave 12 third pass (2026-12-30), bound REST/GraphQL/BFLA:
//  1. REST: wave 9 made RequestBodyHash mandatory for
//     body-carrying methods in ConfirmTwiceFunction, but
//     ConfirmTwiceBound still let a caller who supplied
//     Method POST/PUT/PATCH/QUERY omit the body hash on
//     both runs — POST /orders/search {"id":1} and
//     {"id":2} reproduced each other, the exact
//     body-target gap the hash exists to close.
//  2. REST/GraphQL: a volunteered proof value was only
//     cross-checked against Decision.MarkerHash for
//     RulePrivateValue, while ConfirmTwiceFunction
//     cross-checks any marker-bound run. Two runs could
//     volunteer the same unrelated proof value beside a
//     canary confirmation and the outcome attested that
//     unrelated value's hash as the proof binding.

func TestWave12BoundBodyHashRequiredForBodyMethods(t *testing.T) {
	const url = "https://example.com/orders/search"
	for _, method := range []string{"POST", "PUT", "PATCH", "QUERY", "post"} {
		out := ConfirmTwiceBound(
			BoundRun{Decision: boundCanaryDecision(), ObjectURL: url, Method: method},
			BoundRun{Decision: boundCanaryDecision(), ObjectURL: url, Method: method},
		)
		if out.Decision.Reportable || out.Decision.Verdict != Inconclusive ||
			out.Decision.Rule != RuleRequestBindingUnbound {
			t.Errorf("%s without body hash: want INCONCLUSIVE/%s, got %+v",
				method, RuleRequestBindingUnbound, out.Decision)
		}
		if out.Binding != (ObjectBinding{}) {
			t.Errorf("%s without body hash attests a binding: %+v", method, out.Binding)
		}
	}
	// Positive controls: same body hash reports, an
	// explicitly empty body hashes and reports, a
	// bodyless method still needs no hash, and the
	// legacy no-method form is unchanged.
	for name, body := range map[string]string{
		"same body":  `{"id":12}`,
		"empty body": "",
	} {
		run := BoundRun{Decision: boundCanaryDecision(), ObjectURL: url,
			Method: "POST", RequestBodyHash: RequestBodyHash(body)}
		if out := ConfirmTwiceBound(run, run); !out.Decision.Reportable {
			t.Errorf("POST %s must report: %+v", name, out.Decision)
		}
	}
	for _, method := range []string{"GET", ""} {
		run := BoundRun{Decision: boundCanaryDecision(), ObjectURL: url, Method: method}
		if out := ConfirmTwiceBound(run, run); !out.Decision.Reportable {
			t.Errorf("method %q without body hash must still report: %+v",
				method, out.Decision)
		}
	}
}

func TestWave12VolunteeredProofCrossCheckedAgainstMarker(t *testing.T) {
	// Canary decision whose marker hash is the hash of a
	// known marker value, so the matching volunteered
	// proof can be supplied as a positive control.
	decision := boundCanaryDecision()
	decision.MarkerHash = ProofValueHash("canary-marker-value")

	// REST: same unrelated proof on both runs must not
	// be attested beside the canary confirmation.
	const url = "https://example.com/orders/12"
	rest := BoundRun{Decision: decision, ObjectURL: url,
		ProofValue: "some-unrelated-value"}
	if out := ConfirmTwiceBound(rest, rest); out.Decision.Reportable ||
		out.Decision.Rule != RuleProofValueMismatch {
		t.Errorf("REST unrelated volunteered proof: want %s downgrade, got %+v",
			RuleProofValueMismatch, out.Decision)
	}
	rest.ProofValue = "canary-marker-value"
	if out := ConfirmTwiceBound(rest, rest); !out.Decision.Reportable ||
		out.ProofValueHash != decision.MarkerHash {
		t.Errorf("REST matching volunteered proof must report: %+v", out.Decision)
	}
	// No volunteered proof: marker hash alone still binds.
	rest.ProofValue = ""
	if out := ConfirmTwiceBound(rest, rest); !out.Decision.Reportable {
		t.Errorf("REST marker-only pair must still report: %+v", out.Decision)
	}

	// GraphQL: same bar.
	body := gqlEnv(`query Q($id: ID!) { order(id: $id) { id } }`,
		`{"id":"victim-1"}`)
	gql := GraphQLBoundRun{Decision: decision, EndpointURL: gqlBoundEndpoint,
		RequestBody: body, ProofValue: "some-unrelated-value"}
	if out := ConfirmTwiceGraphQL(gql, gql); out.Decision.Reportable ||
		out.Decision.Rule != RuleProofValueMismatch {
		t.Errorf("GraphQL unrelated volunteered proof: want %s downgrade, got %+v",
			RuleProofValueMismatch, out.Decision)
	}
	gql.ProofValue = "canary-marker-value"
	if out := ConfirmTwiceGraphQL(gql, gql); !out.Decision.Reportable ||
		out.ProofValueHash != decision.MarkerHash {
		t.Errorf("GraphQL matching volunteered proof must report: %+v", out.Decision)
	}
	gql.ProofValue = ""
	if out := ConfirmTwiceGraphQL(gql, gql); !out.Decision.Reportable {
		t.Errorf("GraphQL marker-only pair must still report: %+v", out.Decision)
	}

	// BFLA parity control: ConfirmTwiceFunction already
	// cross-checks; pin that it still does.
	fnDecision := functionBoundMarkerDecision()
	fnDecision.MarkerHash = ProofValueHash("canary-marker-value")
	fn := FunctionBoundRun{Decision: fnDecision, Method: "GET",
		FunctionURL: "https://example.com/admin/users",
		ProofValue:  "some-unrelated-value"}
	if out := ConfirmTwiceFunction(fn, fn); out.Decision.Reportable ||
		out.Decision.Rule != RuleProofValueMismatch {
		t.Errorf("BFLA unrelated volunteered proof: want %s downgrade, got %+v",
			RuleProofValueMismatch, out.Decision)
	}
	fn.ProofValue = "canary-marker-value"
	if out := ConfirmTwiceFunction(fn, fn); !out.Decision.Reportable {
		t.Errorf("BFLA matching volunteered proof must report: %+v", out.Decision)
	}
}
