package gqllab

// 2026-12-20 wave26 reviewer second pass: oversized
// body truncation, nested-alias amplification, literal
// number coercion, unselected-operation and unused-
// fragment validation, directive argument shape.

import (
	"fmt"
	"strings"
	"testing"
)

func TestReview4OversizedBodyRefusedNotTruncated(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// A valid delete envelope padded past the 64 KiB
	// cap: truncating the padding must not turn an
	// over-cap body into an executing one.
	body := `{"query":"mutation { deleteDocument(id: \"` + GlobalID("1") +
		`\") { deleted } }"}` + strings.Repeat(" ", 70<<10)
	code, out := postLab(t, ts, bobAuth, body)
	if code != 400 || strings.Contains(out, `"deleted":true`) ||
		srv.Requests["deleteDocument"] != 0 {
		t.Fatalf("oversized body: code=%d out=%.200s", code, out)
	}
	_, out = postLab(t, ts, bobAuth, searchBody("private"))
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatal("alice document deleted by oversized body")
	}
}

func TestReview4NestedAliasAmplificationCap(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	nested := func(n int) string {
		var b strings.Builder
		b.WriteString(`query { nodes(ids: ["` + GlobalID("2") + `"]) { `)
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "a%d: body ", i)
		}
		b.WriteString("} }")
		return b.String()
	}
	// At the cap nested aliases execute.
	_, out := postLab(t, ts, bobAuth, `{"query":`+jsonString(nested(MaxAliasesPerOperation))+`}`)
	if strings.Count(out, srv.BobMarker) != MaxAliasesPerOperation {
		t.Fatalf("at-cap nested aliases: %.200s", out)
	}
	// One over: refused whole, resolver never runs.
	// A list field multiplies nested aliases per item,
	// so counting root aliases only left this open.
	before := srv.Requests["nodes"]
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(nested(MaxAliasesPerOperation+1))+`}`)
	if strings.Contains(out, srv.BobMarker) || !strings.Contains(out, "too many aliases") {
		t.Fatalf("over-cap nested aliases: %.200s", out)
	}
	if srv.Requests["nodes"] != before {
		t.Fatal("over-cap nested-alias field executed")
	}
	// Aliases written once in a fragment count too.
	var fb strings.Builder
	fb.WriteString(`query { node(id: "` + GlobalID("1") + `") { ...F } } fragment F on Document { `)
	for i := 0; i < MaxAliasesPerOperation+1; i++ {
		fmt.Fprintf(&fb, "a%d: body ", i)
	}
	fb.WriteString("}")
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(fb.String())+`}`)
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, "too many aliases") {
		t.Fatalf("fragment nested aliases: %.200s", out)
	}
}

func TestReview4LiteralNumberNotString(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	for name, q := range map[string]string{
		"search numeric literal":  `query { searchDocuments(query: 42) { body } }`,
		"update numeric body":     `mutation { updateDocument(input: {id: "` + GlobalID("1") + `", ownerId: "bob", body: 42}) { body } }`,
		"update numeric ownerId":  `mutation { updateDocument(input: {id: "` + GlobalID("1") + `", ownerId: 7, body: "pwned"}) { body } }`,
		"connection string first": `query { documentsConnection(first: "10") { edges { node { body } } } }`,
		"float id literal":        `query { node(id: 1.5) { body } }`,
		"float ids element":       `query { nodes(ids: [1.5]) { body } }`,
		"type numeric name":       `query { __type(name: 42) { name } }`,
	} {
		_, out := postLab(t, ts, bobAuth, `{"query":`+jsonString(q)+`}`)
		if strings.Contains(out, srv.AliceMarker) || strings.Contains(out, "pwned") {
			t.Errorf("%s executed: %s", name, out)
		}
	}
	if srv.Requests["searchDocuments"] != 0 || srv.Requests["updateDocument"] != 0 {
		t.Fatalf("refused literal-number fields executed: %v", srv.Requests)
	}
	// Variable shapes of the same coercions refuse too.
	_, out := postLab(t, ts, bobAuth,
		`{"query":"query($first: Int!) { documentsConnection(first: $first) { edges { node { body } } } }","variables":{"first":"10"}}`)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("string first variable executed: %s", out)
	}
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query($n: String!) { __type(name: $n) { name } }","variables":{"n":42}}`)
	if strings.Contains(out, `"name"`) && !strings.Contains(out, "errors") {
		t.Fatalf("numeric __type name variable executed: %s", out)
	}
	// Integer ID literals still coerce (GraphQL ID
	// accepts ints), literal and in a list, and an
	// Int default still executes.
	_, out = postLab(t, ts, bobAuth, `{"query":"query { node(id: 1) { body } }"}`)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("integer id literal must execute: %s", out)
	}
	_, out = postLab(t, ts, bobAuth, `{"query":"query { nodes(ids: [2, 1]) { body } }"}`)
	if !strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, srv.BobMarker) {
		t.Fatalf("integer ids list must execute: %s", out)
	}
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query($first: Int = 10) { documentsConnection(first: $first) { edges { node { body } } } }"}`)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("integer first default must execute: %s", out)
	}
}

func TestReview4UnselectedOperationValidated(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	cases := map[string]struct{ query, op string }{
		"delete in unselected query": {
			`query A { __typename } query B { deleteDocument(id: "` + GlobalID("1") + `") { deleted } }`, "A"},
		"delete in unselected subscription": {
			`query A { __typename } subscription B { deleteDocument(id: "` + GlobalID("1") + `") { deleted } }`, "A"},
		"query field in unselected mutation": {
			`mutation A { deleteDocument(id: "` + GlobalID("1") + `") { deleted } } mutation B { node(id: "` + GlobalID("1") + `") { body } }`, "A"},
		"duplicate keys in unselected": {
			`query A { __typename } query B { x: node(id: "` + GlobalID("1") + `") { body } x: document(id: "` + GlobalID("1") + `") { body } }`, "A"},
		"anonymous beside named": {
			`{ __typename } query B { node(id: "` + GlobalID("1") + `") { body } }`, "B"},
		"unnamed query beside named": {
			`query { __typename } query B { node(id: "` + GlobalID("1") + `") { body } }`, "B"},
	}
	for name, c := range cases {
		body := `{"query":` + jsonString(c.query) + `,"operationName":"` + c.op + `"}`
		_, out := postLab(t, ts, bobAuth, body)
		if strings.Contains(out, srv.AliceMarker) || strings.Contains(out, `"deleted":true`) ||
			strings.Contains(out, `"__typename":"Query"`) {
			t.Errorf("%s executed: %s", name, out)
		}
	}
	if srv.Requests["deleteDocument"] != 0 || srv.Requests["node"] != 0 {
		t.Fatalf("unselected-operation refusal still executed: %v", srv.Requests)
	}
}

func TestReview4UnusedFragmentTypeValidated(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	for name, q := range map[string]string{
		"unused fragment on unknown type": `query { __typename } fragment F on User { body }`,
		"unused Node fragment with body":  `query { __typename } fragment F on Node { body }`,
		"spread Node fragment with body":  `query { node(id: "` + GlobalID("1") + `") { ...F } } fragment F on Node { body }`,
		"inline Node fragment with body":  `query { node(id: "` + GlobalID("1") + `") { ... on Node { body } } }`,
		"unused Query fragment bogus":     `query { __typename } fragment F on Query { bogus { id } }`,
		"unused Query fragment mutation":  `query { __typename } fragment F on Query { deleteDocument(id: "` + GlobalID("1") + `") { deleted } }`,
	} {
		_, out := postLab(t, ts, bobAuth, `{"query":`+jsonString(q)+`}`)
		if strings.Contains(out, srv.AliceMarker) || strings.Contains(out, `"__typename":"Query"`) {
			t.Errorf("%s executed: %s", name, out)
		}
	}
	// A Node fragment selecting only id is valid and
	// returns no body.
	_, out := postLab(t, ts, bobAuth,
		`{"query":`+jsonString(`query { node(id: "`+GlobalID("1")+`") { ...F } } fragment F on Node { id }`)+`}`)
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, GlobalID("1")) {
		t.Fatalf("Node id fragment: %s", out)
	}
}

func TestReview4DirectiveAndSyntaxShape(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	for name, q := range map[string]string{
		"skip extra argument": `query { node(id: "` + GlobalID("1") + `") @skip(if: false, bogus: true) { body } }`,
		"include wrong arg":   `query { node(id: "` + GlobalID("1") + `") @include(when: true) { body } }`,
		"empty field args":    `query { viewer() { documents { body } } }`,
		"empty variable defs": `query() { node(id: "` + GlobalID("1") + `") { body } }`,
		"fragment named on":   `query { __typename } fragment on on Document { body }`,
		"nested skip extra":   `query { node(id: "` + GlobalID("1") + `") { body @skip(if: false, bogus: true) } }`,
		"spread skip extra":   `query { node(id: "` + GlobalID("1") + `") { ...F @skip(if: false, bogus: true) } } fragment F on Document { body }`,
	} {
		_, out := postLab(t, ts, bobAuth, `{"query":`+jsonString(q)+`}`)
		if strings.Contains(out, srv.AliceMarker) || strings.Contains(out, `"__typename":"Query"`) {
			t.Errorf("%s executed: %s", name, out)
		}
	}
	if srv.Requests["node"] != 0 || srv.Requests["viewer"] != 0 {
		t.Fatalf("syntax-refused fields executed: %v", srv.Requests)
	}
}
