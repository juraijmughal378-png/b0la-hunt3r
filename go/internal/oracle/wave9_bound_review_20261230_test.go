package oracle

import "testing"

// Wave 9 second pass (2026-12-30), different angles on
// the three binders/judges:
//  1. GraphQL: variable-definition directives were
//     parsed and discarded, so a directive that can
//     transform/coerce the variable value server-side
//     (@transform, custom auth/coercion directives)
//     could retarget the request without changing the
//     binding — while operation/field/fragment
//     directives all bind.
//  2. Function: RequestBodyHash was optional even for
//     body-carrying methods, so POST /admin/delete
//     {"id":1} and {"id":2} reproduced each other when
//     neither run supplied a body hash — the exact
//     body-target gap the hash exists to close.
//  3. Markerless delete: semantic identity treated any
//     field ending in "id" (valid, paid) as identity,
//     and a token whose only scope field was mutable
//     (quantity) counted as strong, so a flag/quantity
//     flip on a surviving object read as a deletion.

func TestWave9GraphQLVariableDefinitionDirectivesBind(t *testing.T) {
	vars := `{"id":"victim-1"}`
	withDirective := gqlEnv(
		`query Q($id: ID! @transform(prefix: "a", mode: FULL)) { order(id: $id) { id } }`, vars)
	// Different directive argument: different request.
	gqlAssertDifferentBinding(t, withDirective, gqlEnv(
		`query Q($id: ID! @transform(prefix: "b", mode: FULL)) { order(id: $id) { id } }`, vars))
	// Directive present vs absent: different request.
	gqlAssertDifferentBinding(t, withDirective, gqlEnv(
		`query Q($id: ID!) { order(id: $id) { id } }`, vars))
	// Different directive name: different request.
	gqlAssertDifferentBinding(t, withDirective, gqlEnv(
		`query Q($id: ID! @other(prefix: "a", mode: FULL)) { order(id: $id) { id } }`, vars))
	// Positive controls: argument order is spelling, and
	// variable-definition order is spelling (the
	// directive stays attached to its own variable).
	gqlAssertSameBinding(t, withDirective, gqlEnv(
		`query Q($id: ID! @transform(mode: FULL, prefix: "a")) { order(id: $id) { id } }`, vars))
	gqlAssertSameBinding(t,
		gqlEnv(`query Q($a: ID! @transform(prefix: "a"), $b: ID!) { x: order(id: $a) { id } y: order(id: $b) { id } }`,
			`{"a":"own-1","b":"victim-1"}`),
		gqlEnv(`query Q($b: ID!, $a: ID! @transform(prefix: "a")) { y: order(id: $b) { id } x: order(id: $a) { id } }`,
			`{"a":"own-1","b":"victim-1"}`))
	// A directive on a different variable is a different
	// request even with identical arguments.
	gqlAssertDifferentBinding(t,
		gqlEnv(`query Q($a: ID! @transform(prefix: "a"), $b: ID!) { x: order(id: $a) { id } y: order(id: $b) { id } }`,
			`{"a":"own-1","b":"victim-1"}`),
		gqlEnv(`query Q($a: ID!, $b: ID! @transform(prefix: "a")) { x: order(id: $a) { id } y: order(id: $b) { id } }`,
			`{"a":"own-1","b":"victim-1"}`))
}

func TestWave9FunctionBodyHashRequiredForBodyMethods(t *testing.T) {
	const url = "https://example.com/admin/delete"
	for _, method := range []string{"POST", "PUT", "PATCH", "QUERY"} {
		out := ConfirmTwiceFunction(
			functionBoundRun(method, url),
			functionBoundRun(method, url),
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
	// explicitly empty body hashes and reports, and a
	// bodyless method still needs no hash.
	for name, body := range map[string]string{
		"same body":  `{"id":1}`,
		"empty body": "",
	} {
		first := functionBoundRun("POST", url)
		first.RequestBodyHash = RequestBodyHash(body)
		second := functionBoundRun("POST", url)
		second.RequestBodyHash = RequestBodyHash(body)
		if out := ConfirmTwiceFunction(first, second); !out.Decision.Reportable {
			t.Errorf("POST %s must report: %+v", name, out.Decision)
		}
	}
	if out := ConfirmTwiceFunction(
		functionBoundRun("GET", url), functionBoundRun("GET", url),
	); !out.Decision.Reportable {
		t.Errorf("GET without body hash must still report: %+v", out.Decision)
	}
}

func TestWave9MarkerlessMutableFieldFlipIsNotDelete(t *testing.T) {
	// valid/paid end in "id" but are mutable flags, not
	// identity: flipping one on a surviving object (with
	// real identity fields beside it) is not a deletion.
	for _, field := range []string{"valid", "paid"} {
		in := MarkerlessDeleteInput{
			OwnerLabel: "alice", AccessedAs: "bob",
			ObjectToken:  `{"id":12,"BasketId":14,"` + field + `":1}`,
			ControlToken: `{"id":13,"BasketId":14,"` + field + `":1}`,
			PreStatus:    200,
			PreBody: `[{"id":12,"BasketId":14,"` + field + `":1},` +
				`{"id":13,"BasketId":14,"` + field + `":1}]`,
			WriteStatus: 200,
			PostStatus:  200,
			PostBody: `[{"id":12,"BasketId":14,"` + field + `":0},` +
				`{"id":13,"BasketId":14,"` + field + `":1}]`,
		}
		if d := JudgeMarkerlessDelete(in); d.Verdict == Confirmed {
			t.Errorf("%s flip on surviving object confirmed as delete: %+v", field, d)
		}
		// Positive control: the same token shape with the
		// object truly gone still confirms.
		in.PostBody = `[{"id":13,"BasketId":14,"` + field + `":1}]`
		if d := JudgeMarkerlessDelete(in); d.Verdict != Confirmed ||
			d.Class != ClassObjectDelete {
			t.Errorf("%s token, object gone: want CONFIRMED, got %+v", field, d)
		}
	}

	// A token whose only scope field is mutable
	// (quantity) is not a composite identity: a quantity
	// change must not confirm, and even a disappearance
	// beside such a token is refused rather than judged.
	in := MarkerlessDeleteInput{
		OwnerLabel: "alice", AccessedAs: "bob",
		ObjectToken:  `{"id":12,"quantity":3}`,
		ControlToken: `{"id":13,"quantity":3}`,
		PreStatus:    200,
		PreBody:      `[{"id":12,"quantity":3},{"id":13,"quantity":3}]`,
		WriteStatus:  200,
		PostStatus:   200,
		PostBody:     `[{"id":12,"quantity":4},{"id":13,"quantity":3}]`,
	}
	if d := JudgeMarkerlessDelete(in); d.Verdict == Confirmed {
		t.Errorf("quantity change confirmed as delete: %+v", d)
	}
	in.PostBody = `[{"id":13,"quantity":3}]`
	if d := JudgeMarkerlessDelete(in); d.Verdict == Confirmed {
		t.Errorf("quantity-scoped token confirmed a delete: %+v", d)
	}

	// Positive control: the canonical composite token
	// still confirms.
	if d := JudgeMarkerlessDelete(markerlessInput()); d.Verdict != Confirmed {
		t.Errorf("canonical markerless delete must still confirm: %+v", d)
	}
}
