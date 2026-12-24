package oracle

import (
	"strconv"
	"strings"
	"testing"
)

// GraphQL second-run binding (2026-12-24): the object ID
// rides in the request body, so these tests pin both
// directions — spellings that cannot name a different
// object must bind identically, and every adversarial
// near-miss (swapped victim ID, alias/variable swap,
// batch/list reordering, typed-ID confusion) must not.

const gqlBoundEndpoint = "https://example.com/graphql"

func gqlEnv(query, variables string) string {
	if variables == "" {
		return `{"query":` + strconv.Quote(query) + `}`
	}
	return `{"query":` + strconv.Quote(query) +
		`,"variables":` + variables + `}`
}

func gqlEnvOp(query, variables, operationName string) string {
	body := `{"query":` + strconv.Quote(query)
	if variables != "" {
		body += `,"variables":` + variables
	}
	return body + `,"operationName":` + strconv.Quote(operationName) + `}`
}

func gqlMustBind(t *testing.T, endpoint, body string) ObjectBinding {
	t.Helper()
	binding, err := BindGraphQLRequest(endpoint, body)
	if err != nil {
		t.Fatalf("BindGraphQLRequest(%q, %q): %v", endpoint, body, err)
	}
	if len(binding.Hash) != 64 || len(binding.TemplateHash) != 64 ||
		len(binding.ObjectHash) != 64 {
		t.Fatalf("binding is not hash-only SHA-256: %+v", binding)
	}
	return binding
}

func gqlAssertSameBinding(t *testing.T, first, second string) {
	t.Helper()
	a := gqlMustBind(t, gqlBoundEndpoint, first)
	b := gqlMustBind(t, gqlBoundEndpoint, second)
	if a != b {
		t.Errorf("same GraphQL object did not bind:\n %s -> %+v\n %s -> %+v",
			first, a, second, b)
	}
}

func gqlAssertDifferentBinding(t *testing.T, first, second string) {
	t.Helper()
	a := gqlMustBind(t, gqlBoundEndpoint, first)
	b := gqlMustBind(t, gqlBoundEndpoint, second)
	if a.Hash == b.Hash {
		t.Errorf("different GraphQL requests bound identically:\n %s\n %s",
			first, second)
	}
}

func TestBindGraphQLFoldsHarmlessSpellings(t *testing.T) {
	const byID = `query GetOrder($id: ID!) { order(id: $id) { id email } }`
	pairs := []struct{ name, first, second string }{
		{"json key order and variable order",
			`{"query":"query Q($a: ID!, $b: ID!) { x: order(id: $a) { id } y: order(id: $b) { id } }","variables":{"a":"own-1","b":"victim-1"},"operationName":"Q"}`,
			`{"operationName":"Q","variables":{"b":"victim-1","a":"own-1"},"query":"query Q($b: ID!, $a: ID!) { y: order(id: $b) { id } x: order(id: $a) { id } }"}`},
		{"query whitespace comments and commas",
			gqlEnv(byID, `{"id":"victim-1"}`),
			gqlEnv("# leading comment\nquery   GetOrder ( $id : ID! ) {\n order ( id : $id , ) { id, email } # trailing\n}",
				`{"id":"victim-1"}`)},
		{"literal string ID vs variable",
			gqlEnv(`query GetOrder { order(id: "victim-1") { id email } }`, ""),
			gqlEnv(byID, `{"id":"victim-1"}`)},
		{"literal int ID vs numeric variable",
			gqlEnv(`query GetOrder { order(id: 42) { id email } }`, ""),
			gqlEnv(byID, `{"id":42}`)},
		{"variable default vs supplied vs literal",
			gqlEnv(`query GetOrder($id: ID! = "victim-1") { order(id: $id) { id email } }`, `{}`),
			gqlEnv(byID, `{"id":"victim-1"}`)},
		{"variables as JSON string vs object",
			`{"query":` + strconv.Quote(byID) + `,"variables":"{\"id\":\"victim-1\"}"}`,
			gqlEnv(byID, `{"id":"victim-1"}`)},
		{"operationName absent vs explicit for single named operation",
			gqlEnv(byID, `{"id":"victim-1"}`),
			gqlEnvOp(byID, `{"id":"victim-1"}`, "GetOrder")},
		{"variables absent vs null vs empty",
			gqlEnv(`{ order(id: "victim-1") { id } }`, ""),
			`{"query":"{ order(id: \"victim-1\") { id } }","variables":null}`},
		{"operationName empty vs absent",
			gqlEnv(`{ order(id: "victim-1") { id } }`, ""),
			gqlEnvOp(`{ order(id: "victim-1") { id } }`, "", "")},
		{"query root field order with alias mapping kept",
			gqlEnv(`query { mine: order(id: "own-1") { id } victim: order(id: "victim-1") { id } }`, ""),
			gqlEnv(`query { victim: order(id: "victim-1") { id } mine: order(id: "own-1") { id } }`, "")},
		{"nested selection and argument order",
			gqlEnv(`query { order(id: "victim-1", view: FULL) { email id } }`, ""),
			gqlEnv(`query { order(view: FULL, id: "victim-1") { id email } }`, "")},
		{"input object key order, nested id literal vs variable",
			gqlEnv(`query { order(input: {id: "victim-1", note: "x"}) { id } }`, ""),
			gqlEnv(`query ($input: OrderInput!) { order(input: $input) { id } }`,
				`{"input":{"note":"x","id":"victim-1"}}`)},
		{"fragment spread vs inline fragment",
			gqlEnv(`query { ...F } fragment F on Query { order(id: "victim-1") { id } }`, ""),
			gqlEnv(`query { ... on Query { order(id: "victim-1") { id } } }`, "")},
		{"fragment definition position",
			gqlEnv(`fragment F on Query { order(id: "victim-1") { id } } query { ...F }`, ""),
			gqlEnv(`query { ...F } fragment F on Query { order(id: "victim-1") { id } }`, "")},
		{"string escape spelling of same ID value",
			gqlEnv(`query { order(id: "victim-1") { id } }`, ""),
			gqlEnv("query { order(id: \"victim\\u002d1\") { id } }", "")},
		{"block string vs plain string argument",
			gqlEnv("query { order(id: \"victim-1\", note: \"\"\"hello\"\"\") { id } }", ""),
			gqlEnv(`query { order(id: "victim-1", note: "hello") { id } }`, "")},
		{"credential argument rotation does not retarget",
			gqlEnv(`mutation { updateOrder(id: "victim-1", password: "first-secret-value") { id } }`, ""),
			gqlEnv(`mutation { updateOrder(id: "victim-1", password: "rotated-secret-value") { id } }`, "")},
		{"credential extra variable rotation",
			gqlEnv(byID, `{"id":"victim-1","access_token":"first-secret-value"}`),
			gqlEnv(byID, `{"id":"victim-1","access_token":"rotated-secret-value"}`)},
		{"selected operation among several vs alone",
			gqlEnvOp(`query A { order(id: "victim-1") { id } } query B { order(id: "own-1") { id } }`, "", "A"),
			gqlEnvOp(`query A { order(id: "victim-1") { id } }`, "", "A")},
		{"batch element key order",
			`[{"query":"{ order(id: \"victim-1\") { id } }"},{"query":"{ order(id: \"own-1\") { id } }"}]`,
			`[{"variables":{},"query":"{ order(id: \"victim-1\") { id } }"},{"query":"{ order(id: \"own-1\") { id } }"}]`},
	}
	for _, tc := range pairs {
		t.Run(tc.name, func(t *testing.T) {
			gqlAssertSameBinding(t, tc.first, tc.second)
		})
	}
	// Endpoint harmless respelling folds through
	// BindObjectURL exactly as the URL binder does.
	body := gqlEnv(byID, `{"id":"victim-1"}`)
	a := gqlMustBind(t, "https://example.com/graphql", body)
	b := gqlMustBind(t, "HTTPS://EXAMPLE.COM:443/graphql/?utm_source=x", body)
	if a != b {
		t.Errorf("endpoint respelling did not bind: %+v vs %+v", a, b)
	}
}

func TestBindGraphQLNearMissesDoNotBind(t *testing.T) {
	const byID = `query GetOrder($id: ID!) { order(id: $id) { id email } }`
	pairs := []struct{ name, first, second string }{
		{"swapped victim ID in second run",
			gqlEnv(byID, `{"id":"victim-1"}`),
			gqlEnv(byID, `{"id":"victim-2"}`)},
		{"different root field same ID",
			gqlEnv(`query { order(id: "victim-1") { id } }`, ""),
			gqlEnv(`query { invoice(id: "victim-1") { id } }`, "")},
		{"query vs mutation",
			gqlEnv(`query { order(id: "victim-1") { id } }`, ""),
			gqlEnv(`mutation { order(id: "victim-1") { id } }`, "")},
		{"query vs subscription",
			gqlEnv(`query { order(id: "victim-1") { id } }`, ""),
			gqlEnv(`subscription { order(id: "victim-1") { id } }`, "")},
		{"operation name differs",
			gqlEnv(`query GetOrder { order(id: "victim-1") { id } }`, ""),
			gqlEnv(`query FetchOrder { order(id: "victim-1") { id } }`, "")},
		{"anonymous vs named operation",
			gqlEnv(`{ order(id: "victim-1") { id } }`, ""),
			gqlEnv(`query GetOrder { order(id: "victim-1") { id } }`, "")},
		{"alias renamed",
			gqlEnv(`query { victim: order(id: "victim-1") { id } }`, ""),
			gqlEnv(`query { target: order(id: "victim-1") { id } }`, "")},
		{"alias own/victim ID assignment swapped",
			gqlEnv(`query { mine: order(id: "own-1") { id } victim: order(id: "victim-1") { id } }`, ""),
			gqlEnv(`query { mine: order(id: "victim-1") { id } victim: order(id: "own-1") { id } }`, "")},
		{"variable values swapped between variables",
			gqlEnv(`query Q($a: ID!, $b: ID!) { x: order(id: $a) { id } y: order(id: $b) { id } }`,
				`{"a":"own-1","b":"victim-1"}`),
			gqlEnv(`query Q($a: ID!, $b: ID!) { x: order(id: $a) { id } y: order(id: $b) { id } }`,
				`{"a":"victim-1","b":"own-1"}`)},
		{"batch order swapped",
			`[{"query":"{ order(id: \"victim-1\") { id } }"},{"query":"{ order(id: \"own-1\") { id } }"}]`,
			`[{"query":"{ order(id: \"own-1\") { id } }"},{"query":"{ order(id: \"victim-1\") { id } }"}]`},
		{"batch of one vs single envelope",
			`[{"query":"{ order(id: \"victim-1\") { id } }"}]`,
			gqlEnv(`{ order(id: "victim-1") { id } }`, "")},
		{"ids list order",
			gqlEnv(`query { orders(ids: ["own-1", "victim-1"]) { id } }`, ""),
			gqlEnv(`query { orders(ids: ["victim-1", "own-1"]) { id } }`, "")},
		{"ids list order via variables",
			gqlEnv(`query Q($ids: [ID!]!) { orders(ids: $ids) { id } }`,
				`{"ids":["own-1","victim-1"]}`),
			gqlEnv(`query Q($ids: [ID!]!) { orders(ids: $ids) { id } }`,
				`{"ids":["victim-1","own-1"]}`)},
		{"numeric ID vs string ID",
			gqlEnv(byID, `{"id":42}`),
			gqlEnv(byID, `{"id":"42"}`)},
		{"int ID vs float ID",
			gqlEnv(`query { order(id: 42) { id } }`, ""),
			gqlEnv(`query { order(id: 42.0) { id } }`, "")},
		{"numeric lexeme 42 vs 42.0 in variables",
			gqlEnv(byID, `{"id":42}`),
			gqlEnv(byID, `{"id":42.0}`)},
		{"string ID case (UUID spelling)",
			gqlEnv(byID, `{"id":"550E8400-E29B-41D4-A716-446655440000"}`),
			gqlEnv(byID, `{"id":"550e8400-e29b-41d4-a716-446655440000"}`)},
		{"string ID leading zeros",
			gqlEnv(byID, `{"id":"0042"}`),
			gqlEnv(byID, `{"id":"42"}`)},
		{"enum ID vs string ID",
			gqlEnv(`query { order(id: VICTIM) { id } }`, ""),
			gqlEnv(`query { order(id: "VICTIM") { id } }`, "")},
		{"different subselection",
			gqlEnv(`query { order(id: "victim-1") { email } }`, ""),
			gqlEnv(`query { order(id: "victim-1") { name } }`, "")},
		{"different non-ID argument",
			gqlEnv(`query { order(id: "victim-1", view: FULL) { id } }`, ""),
			gqlEnv(`query { order(id: "victim-1", view: BASIC) { id } }`, "")},
		{"include directive variable flips",
			gqlEnv(`query Q($show: Boolean!) { order(id: "victim-1") { email @include(if: $show) } }`,
				`{"show":true}`),
			gqlEnv(`query Q($show: Boolean!) { order(id: "victim-1") { email @include(if: $show) } }`,
				`{"show":false}`)},
		{"extra ID variable differs",
			gqlEnv(byID, `{"id":"victim-1","ownerId":"alice-1"}`),
			gqlEnv(byID, `{"id":"victim-1","ownerId":"alice-2"}`)},
		{"extra non-ID variable differs",
			gqlEnv(byID, `{"id":"victim-1","locale":"en"}`),
			gqlEnv(byID, `{"id":"victim-1","locale":"ur"}`)},
		{"extensions differ",
			`{"query":"{ order(id: \"victim-1\") { id } }","extensions":{"tenant":"a"}}`,
			`{"query":"{ order(id: \"victim-1\") { id } }","extensions":{"tenant":"b"}}`},
		{"nested input id differs",
			gqlEnv(`query ($input: OrderInput!) { order(input: $input) { id } }`,
				`{"input":{"id":"victim-1"}}`),
			gqlEnv(`query ($input: OrderInput!) { order(input: $input) { id } }`,
				`{"input":{"id":"victim-2"}}`)},
		{"relay node id differs",
			gqlEnv(`query { node(id: "victim-1") { id } }`, ""),
			gqlEnv(`query { node(id: "victim-2") { id } }`, "")},
		{"share token argument binds",
			gqlEnv(`query { share(token: "share-aaa") { id } }`, ""),
			gqlEnv(`query { share(token: "share-bbb") { id } }`, "")},
		{"absent optional vs explicit null",
			gqlEnv(`query Q($view: String) { order(id: "victim-1", view: $view) { id } }`, `{}`),
			gqlEnv(`query Q($view: String) { order(id: "victim-1", view: $view) { id } }`,
				`{"view":null}`)},
		{"mutation root field order",
			gqlEnv(`mutation { a: deleteOrder(id: "victim-1") { id } b: deleteOrder(id: "own-1") { id } }`, ""),
			gqlEnv(`mutation { b: deleteOrder(id: "own-1") { id } a: deleteOrder(id: "victim-1") { id } }`, "")},
		{"root field once vs twice",
			gqlEnv(`query { order(id: "victim-1") { id } }`, ""),
			gqlEnv(`query { order(id: "victim-1") { id } order(id: "victim-1") { id } }`, "")},
		{"fragment type condition differs",
			gqlEnv(`query { ... on Query { order(id: "victim-1") { id } } }`, ""),
			gqlEnv(`query { ... on Mutation { order(id: "victim-1") { id } } }`, "")},
		{"unused fragment differs",
			gqlEnv(`query { order(id: "victim-1") { id } } fragment F on Query { order(id: "own-1") { id } }`, ""),
			gqlEnv(`query { order(id: "victim-1") { id } } fragment F on Query { order(id: "own-2") { id } }`, "")},
		{"variable default differs when absent",
			gqlEnv(`query Q($id: ID! = "victim-1") { order(id: $id) { id } }`, `{}`),
			gqlEnv(`query Q($id: ID! = "victim-2") { order(id: $id) { id } }`, `{}`)},
		{"list of input objects order",
			gqlEnv(`query { orders(filter: [{id: "own-1"}, {id: "victim-1"}]) { id } }`, ""),
			gqlEnv(`query { orders(filter: [{id: "victim-1"}, {id: "own-1"}]) { id } }`, "")},
		{"string argument content whitespace binds",
			gqlEnv(`query { order(id: "victim-1", note: "a b") { id } }`, ""),
			gqlEnv(`query { order(id: "victim-1", note: "a  b") { id } }`, "")},
	}
	for _, tc := range pairs {
		t.Run(tc.name, func(t *testing.T) {
			gqlAssertDifferentBinding(t, tc.first, tc.second)
		})
	}
	// Endpoint identity still binds around the body.
	body := gqlEnv(byID, `{"id":"victim-1"}`)
	base := gqlMustBind(t, gqlBoundEndpoint, body)
	for _, endpoint := range []string{
		"https://other.example.com/graphql",
		"https://example.com/graphql/v2",
		"http://example.com/graphql",
		"https://example.com/graphql?tenant=victim-1",
	} {
		if other := gqlMustBind(t, endpoint, body); other.Hash == base.Hash {
			t.Errorf("endpoint %q bound identically to %q", endpoint, gqlBoundEndpoint)
		}
	}
}

func TestBindGraphQLTemplateObjectSeparation(t *testing.T) {
	// ID-only difference: same template, different object.
	a := gqlMustBind(t, gqlBoundEndpoint,
		gqlEnv(`query { order(id: "victim-1") { id } }`, ""))
	b := gqlMustBind(t, gqlBoundEndpoint,
		gqlEnv(`query { order(id: "victim-2") { id } }`, ""))
	if a.TemplateHash != b.TemplateHash || a.ObjectHash == b.ObjectHash {
		t.Errorf("ID-only difference mis-split: %+v vs %+v", a, b)
	}
	// Non-ID argument difference: different template, same object.
	c := gqlMustBind(t, gqlBoundEndpoint,
		gqlEnv(`query { order(id: "victim-1", view: BASIC) { id } }`, ""))
	d := gqlMustBind(t, gqlBoundEndpoint,
		gqlEnv(`query { order(id: "victim-1", view: FULL) { id } }`, ""))
	if c.TemplateHash == d.TemplateHash || c.ObjectHash != d.ObjectHash {
		t.Errorf("argument-only difference mis-split: %+v vs %+v", c, d)
	}
	// Deterministic.
	again := gqlMustBind(t, gqlBoundEndpoint,
		gqlEnv(`query { order(id: "victim-1") { id } }`, ""))
	if again != a {
		t.Errorf("binding is not deterministic: %+v vs %+v", again, a)
	}
}

func TestBindGraphQLUnboundBodies(t *testing.T) {
	const byID = `query GetOrder($id: ID!) { order(id: $id) { id } }`
	bodies := []struct{ name, body string }{
		{"empty", ""},
		{"whitespace", "  \n\t "},
		{"not json", "{query: order}"},
		{"raw query text is not an envelope", `{ order(id: "victim-1") { id } }`},
		{"scalar number", `42`},
		{"scalar string", `"order"`},
		{"null", `null`},
		{"empty batch", `[]`},
		{"batch non-object element", `[{"query":"{ me { id } }"}, 42]`},
		{"batch one bad element", `[{"query":"{ me { id } }"},{"variables":{}}]`},
		{"missing query", `{"variables":{"id":"victim-1"}}`},
		{"query null persisted only",
			`{"query":null,"extensions":{"persistedQuery":{"version":1,"sha256Hash":"abc"}}}`},
		{"query not string", `{"query":42}`},
		{"query empty", `{"query":""}`},
		{"query comments only", gqlEnv("# nothing here\n", "")},
		{"variables array", gqlEnv(byID, `["victim-1"]`)},
		{"variables scalar", gqlEnv(byID, `"victim-1"`)},
		{"variables string not json",
			`{"query":` + strconv.Quote(byID) + `,"variables":"not json"}`},
		{"variables string not object",
			`{"query":` + strconv.Quote(byID) + `,"variables":"[1]"}`},
		{"operationName not string",
			`{"query":` + strconv.Quote(byID) + `,"operationName":42}`},
		{"operationName selects nothing",
			gqlEnvOp(byID, `{"id":"victim-1"}`, "NoSuchOperation")},
		{"multiple operations no operationName",
			gqlEnv(`query A { order(id: "victim-1") { id } } query B { order(id: "own-1") { id } }`, "")},
		{"anonymous mixed with named",
			gqlEnv(`{ order(id: "victim-1") { id } } query B { me { id } }`, "")},
		{"duplicate json key top level",
			`{"query":"{ me { id } }","query":"{ order(id: \"victim-1\") { id } }"}`},
		{"duplicate json key in variables",
			`{"query":` + strconv.Quote(byID) + `,"variables":{"id":"own-1","id":"victim-1"}}`},
		{"duplicate json key escaped spelling",
			`{"query":` + strconv.Quote(byID) + `,"variables":{"id":"own-1","i\u0064":"victim-1"}}`},
		{"duplicate json key nested",
			gqlEnv(`query Q($input: I!) { order(input: $input) { id } }`,
				`{"input":{"id":"own-1","id":"victim-1"}}`)},
		{"duplicate argument name",
			gqlEnv(`query { order(id: "own-1", id: "victim-1") { id } }`, "")},
		{"duplicate input object key",
			gqlEnv(`query { order(input: {id: "own-1", id: "victim-1"}) { id } }`, "")},
		{"duplicate variable definition",
			gqlEnv(`query Q($id: ID!, $id: ID!) { order(id: $id) { id } }`,
				`{"id":"victim-1"}`)},
		{"duplicate operation name",
			gqlEnvOp(`query A { me { id } } query A { order(id: "victim-1") { id } }`, "", "A")},
		{"duplicate fragment name",
			gqlEnv(`query { ...F } fragment F on Query { me { id } } fragment F on Query { order(id: "victim-1") { id } }`, "")},
		{"unknown fragment",
			gqlEnv(`query { ...Missing }`, "")},
		{"fragment self cycle",
			gqlEnv(`query { ...F } fragment F on Query { ...F }`, "")},
		{"fragment indirect cycle",
			gqlEnv(`query { ...F } fragment F on Query { ...G } fragment G on Query { ...F }`, "")},
		{"undefined variable",
			gqlEnv(`query { order(id: $id) { id } }`, `{"id":"victim-1"}`)},
		{"required variable missing",
			gqlEnv(byID, `{}`)},
		{"null ID literal",
			gqlEnv(`query { order(id: null) { id } }`, "")},
		{"empty string ID literal",
			gqlEnv(`query { order(id: "") { id } }`, "")},
		{"empty ids list literal",
			gqlEnv(`query { orders(ids: []) { id } }`, "")},
		{"null ID variable",
			gqlEnv(`query Q($id: ID) { order(id: $id) { id } }`, `{"id":null}`)},
		{"empty string ID variable",
			gqlEnv(byID, `{"id":""}`)},
		{"absent optional ID variable",
			gqlEnv(`query Q($id: ID) { order(id: $id) { id } }`, `{}`)},
		{"nested null input id",
			gqlEnv(`query Q($input: I!) { order(input: $input) { id } }`,
				`{"input":{"id":null}}`)},
		{"extra null ID variable",
			gqlEnv(byID, `{"id":"victim-1","ownerId":null}`)},
		{"malformed query unclosed",
			gqlEnv(`query { order(id: "victim-1") { id }`, "")},
		{"malformed query bad number",
			gqlEnv(`query { order(id: 012) { id } }`, "")},
		{"malformed query glued number",
			gqlEnv(`query { order(id: 12abc) { id } }`, "")},
		{"type definition in document",
			gqlEnv(`type Query { order: Order } query { me { id } }`, "")},
		{"schema definition in document",
			gqlEnv(`schema { query: Query } query { me { id } }`, "")},
		{"fragment without operation",
			gqlEnv(`fragment F on Query { order(id: "victim-1") { id } }`, "")},
		{"empty selection set",
			gqlEnv(`query { }`, "")},
		{"trailing json data",
			gqlEnv(`{ me { id } }`, "") + ` {"query":"{ order(id: \"victim-1\") { id } }"}`},
		{"unpaired surrogate in variables",
			`{"query":` + strconv.Quote(byID) + `,"variables":{"id":"\ud800"}}`},
		{"variable default references variable",
			gqlEnv(`query Q($a: ID!, $id: ID! = $a) { order(id: $id) { id } }`,
				`{"a":"victim-1"}`)},
	}
	for _, tc := range bodies {
		t.Run(tc.name, func(t *testing.T) {
			if binding, err := BindGraphQLRequest(gqlBoundEndpoint, tc.body); err == nil {
				t.Errorf("unbindable body bound: %+v", binding)
			}
		})
	}

	// Oversized body, deep nesting and a huge batch are
	// unbound, never truncated into a collision.
	oversized := gqlEnv(byID, `{"id":"victim-1","pad":"`+
		strings.Repeat("x", maxGraphQLBodyLen)+`"}`)
	if _, err := BindGraphQLRequest(gqlBoundEndpoint, oversized); err == nil {
		t.Error("oversized body bound")
	}
	deepJSON := gqlEnv(`query Q($input: I!) { order(input: $input) { id } }`,
		`{"input":`+strings.Repeat(`{"a":`, maxGraphQLDepth+5)+`1`+
			strings.Repeat(`}`, maxGraphQLDepth+5)+`}`)
	if _, err := BindGraphQLRequest(gqlBoundEndpoint, deepJSON); err == nil {
		t.Error("deeply nested JSON variables bound")
	}
	deepQuery := "query { " + strings.Repeat("a { ", maxGraphQLDepth+5) +
		"id " + strings.Repeat("} ", maxGraphQLDepth+5) + "}"
	if _, err := BindGraphQLRequest(gqlBoundEndpoint, gqlEnv(deepQuery, "")); err == nil {
		t.Error("deeply nested GraphQL document bound")
	}
	var batch strings.Builder
	batch.WriteByte('[')
	for i := 0; i <= maxGraphQLBatch; i++ {
		if i > 0 {
			batch.WriteByte(',')
		}
		batch.WriteString(`{"query":"{ me { id } }"}`)
	}
	batch.WriteByte(']')
	if _, err := BindGraphQLRequest(gqlBoundEndpoint, batch.String()); err == nil {
		t.Error("oversized batch bound")
	}

	// Endpoint must bind through BindObjectURL too.
	good := gqlEnv(byID, `{"id":"victim-1"}`)
	for _, endpoint := range []string{
		"", "/graphql", "ftp://example.com/graphql",
		"https://user:pass@example.com/graphql",
	} {
		if _, err := BindGraphQLRequest(endpoint, good); err == nil {
			t.Errorf("unbindable endpoint %q bound", endpoint)
		}
	}
}

func gqlCanaryRun(body string) GraphQLBoundRun {
	return GraphQLBoundRun{
		Decision:    boundCanaryDecision(),
		EndpointURL: gqlBoundEndpoint,
		RequestBody: body,
	}
}

func TestConfirmTwiceGraphQLReportable(t *testing.T) {
	// Canary proof, literal ID in run 1 and the same ID
	// through a variable in run 2.
	out := ConfirmTwiceGraphQL(
		gqlCanaryRun(gqlEnv(`query GetOrder { order(id: "victim-1") { id email } }`, "")),
		gqlCanaryRun(gqlEnv(`query GetOrder($id: ID!) { order(id: $id) { id email } }`,
			`{"id":"victim-1"}`)),
	)
	if !out.Decision.Reportable || out.Decision.Verdict != Confirmed ||
		out.Decision.Reproductions != 2 {
		t.Fatalf("bound GraphQL pair not reportable: %+v", out.Decision)
	}
	if out.Binding.Hash == "" || out.ProofValueHash != "" {
		t.Errorf("unexpected binding/proof on canary outcome: %+v", out)
	}
	if !strings.Contains(out.Decision.Reason, "GraphQL object binding matched") {
		t.Errorf("success reason does not name the binding: %q", out.Decision.Reason)
	}

	// Private-value proof bound by the raw value, batch body.
	const value = "alice@lab.local"
	d := boundPrivateDecision(ProofValueHash(value))
	batch := `[{"query":"query { order(id: \"victim-1\") { email } }"}]`
	out = ConfirmTwiceGraphQL(
		GraphQLBoundRun{Decision: d, EndpointURL: gqlBoundEndpoint,
			RequestBody: batch, ProofValue: value},
		GraphQLBoundRun{Decision: d, EndpointURL: gqlBoundEndpoint,
			RequestBody: batch, ProofValue: value},
	)
	if !out.Decision.Reportable || out.ProofValueHash != ProofValueHash(value) {
		t.Fatalf("private GraphQL pair not reportable: %+v", out)
	}

	// Legacy field-only private shape: proof hash binds it.
	legacy := boundPrivateDecision("")
	body := gqlEnv(`query { order(id: "victim-1") { email } }`, "")
	out = ConfirmTwiceGraphQL(
		GraphQLBoundRun{Decision: legacy, EndpointURL: gqlBoundEndpoint,
			RequestBody: body, ProofValueHash: strings.ToUpper(ProofValueHash(value))},
		GraphQLBoundRun{Decision: legacy, EndpointURL: gqlBoundEndpoint,
			RequestBody: body, ProofValueHash: ProofValueHash(value)},
	)
	if !out.Decision.Reportable {
		t.Fatalf("field-only private GraphQL pair not reportable: %+v", out.Decision)
	}
}

func TestConfirmTwiceGraphQLMismatchDowngrades(t *testing.T) {
	cases := []struct{ name, first, second string }{
		{"swapped victim ID",
			gqlEnv(`query Q($id: ID!) { order(id: $id) { id } }`, `{"id":"victim-1"}`),
			gqlEnv(`query Q($id: ID!) { order(id: $id) { id } }`, `{"id":"victim-2"}`)},
		{"different root field",
			gqlEnv(`query { order(id: "victim-1") { id } }`, ""),
			gqlEnv(`query { invoice(id: "victim-1") { id } }`, "")},
		{"query vs mutation",
			gqlEnv(`query { order(id: "victim-1") { id } }`, ""),
			gqlEnv(`mutation { order(id: "victim-1") { id } }`, "")},
		{"batch element ID swapped",
			`[{"query":"{ order(id: \"victim-1\") { id } }"}]`,
			`[{"query":"{ order(id: \"victim-2\") { id } }"}]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := ConfirmTwiceGraphQL(gqlCanaryRun(tc.first), gqlCanaryRun(tc.second))
			if out.Decision.Verdict != Inconclusive ||
				out.Decision.Rule != RuleGraphQLBindingMismatch ||
				out.Decision.Reportable || out.Decision.Reproductions != 1 {
				t.Fatalf("mismatch not downgraded: %+v", out.Decision)
			}
			if out.Binding != (ObjectBinding{}) || out.ProofValueHash != "" {
				t.Errorf("non-reportable outcome attests a binding: %+v", out)
			}
			for _, raw := range []string{"victim-1", "victim-2", "order", "invoice"} {
				if strings.Contains(out.Decision.Reason, raw) {
					t.Errorf("reason leaks raw %q: %q", raw, out.Decision.Reason)
				}
			}
		})
	}
}

func TestConfirmTwiceGraphQLUnboundDowngrades(t *testing.T) {
	good := gqlEnv(`query { order(id: "victim-1") { id } }`, "")
	for _, tc := range []struct{ name, first, second string }{
		{"second body missing", good, ""},
		{"first body malformed", "{not json", good},
		{"second body duplicate keys", good,
			`{"query":"{ me { id } }","query":"{ order(id: \"victim-1\") { id } }"}`},
		{"second body oversized", good,
			gqlEnv(`query Q($id: ID!) { order(id: $id) { id } }`,
				`{"id":"victim-1","pad":"`+strings.Repeat("x", maxGraphQLBodyLen)+`"}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := ConfirmTwiceGraphQL(gqlCanaryRun(tc.first), gqlCanaryRun(tc.second))
			if out.Decision.Verdict != Inconclusive ||
				out.Decision.Rule != RuleGraphQLBindingUnbound ||
				out.Decision.Reportable || out.Decision.Reproductions != 1 {
				t.Fatalf("unbound not downgraded: %+v", out.Decision)
			}
			if out.Binding != (ObjectBinding{}) {
				t.Errorf("non-reportable outcome attests a binding: %+v", out)
			}
		})
	}
	// Missing endpoint is unbound too.
	run := gqlCanaryRun(good)
	run.EndpointURL = ""
	out := ConfirmTwiceGraphQL(gqlCanaryRun(good), run)
	if out.Decision.Rule != RuleGraphQLBindingUnbound || out.Decision.Reportable {
		t.Fatalf("missing endpoint not unbound: %+v", out.Decision)
	}
}

func TestConfirmTwiceGraphQLOnlyReportablePairsChecked(t *testing.T) {
	// Garbage bodies must not rewrite a pair ConfirmTwice
	// already settled: binding is checked only on a
	// reportable pair.
	refused := Decision{
		Verdict: NotConfirmed, Rule: RuleRefused,
		OwnerLabel: "alice", AccessedAs: "bob",
		Reason: "access refused",
	}
	out := ConfirmTwiceGraphQL(
		GraphQLBoundRun{Decision: refused, RequestBody: "{garbage"},
		GraphQLBoundRun{Decision: refused, RequestBody: "{garbage"},
	)
	if out.Decision.Verdict != NotConfirmed || out.Decision.Rule != RuleRefused {
		t.Fatalf("refused pair rewritten by binding check: %+v", out.Decision)
	}
	// Confirmed once only: stays the ConfirmTwice outcome.
	out = ConfirmTwiceGraphQL(
		gqlCanaryRun("{garbage"),
		GraphQLBoundRun{Decision: refused, RequestBody: "{garbage"},
	)
	if out.Decision.Rule == RuleGraphQLBindingUnbound ||
		out.Decision.Rule == RuleGraphQLBindingMismatch || out.Decision.Reportable {
		t.Fatalf("unreproduced pair rewritten by binding check: %+v", out.Decision)
	}
	// Confirmed twice but not the same finding (marker
	// differs): ConfirmTwice already refuses it.
	other := boundCanaryDecision()
	other.MarkerHash = strings.Repeat("b", 64)
	out = ConfirmTwiceGraphQL(
		gqlCanaryRun("{garbage"),
		GraphQLBoundRun{Decision: other, EndpointURL: gqlBoundEndpoint,
			RequestBody: "{garbage"},
	)
	if out.Decision.Reportable ||
		out.Decision.Rule == RuleGraphQLBindingUnbound {
		t.Fatalf("different-finding pair rewritten by binding check: %+v", out.Decision)
	}
}

func TestConfirmTwiceGraphQLProofHandling(t *testing.T) {
	const value = "alice@lab.local"
	body := gqlEnv(`query { order(id: "victim-1") { email } }`, "")
	privateRun := func(proofValue, proofHash string) GraphQLBoundRun {
		return GraphQLBoundRun{
			Decision:       boundPrivateDecision(ProofValueHash(value)),
			EndpointURL:    gqlBoundEndpoint,
			RequestBody:    body,
			ProofValue:     proofValue,
			ProofValueHash: proofHash,
		}
	}
	cases := []struct {
		name     string
		first    GraphQLBoundRun
		second   GraphQLBoundRun
		wantRule string
	}{
		{"private proof missing on both",
			privateRun("", ""), privateRun("", ""), RuleProofValueUnbound},
		{"private proof missing on second",
			privateRun(value, ""), privateRun("", ""), RuleProofValueUnbound},
		{"proof values differ",
			privateRun(value, ""), privateRun("alice@other.local", ""),
			RuleProofValueMismatch},
		{"proof hash malformed",
			privateRun("", "not-a-hash"), privateRun(value, ""),
			RuleProofValueUnbound},
		{"proof value and hash disagree",
			privateRun(value, ProofValueHash("alice@other.local")),
			privateRun(value, ""), RuleProofValueUnbound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := ConfirmTwiceGraphQL(tc.first, tc.second)
			if out.Decision.Verdict != Inconclusive ||
				out.Decision.Rule != tc.wantRule ||
				out.Decision.Reportable || out.Decision.Reproductions != 1 {
				t.Fatalf("proof failure not downgraded: %+v", out.Decision)
			}
			if strings.Contains(out.Decision.Reason, value) {
				t.Errorf("reason leaks proof value: %q", out.Decision.Reason)
			}
		})
	}
	// Supplied proof that is not the deciding value
	// (marker-hash cross-check), same wrong value twice.
	wrong := "mallory@lab.local"
	out := ConfirmTwiceGraphQL(privateRun(wrong, ""), privateRun(wrong, ""))
	if out.Decision.Rule != RuleProofValueMismatch || out.Decision.Reportable {
		t.Fatalf("non-deciding proof accepted: %+v", out.Decision)
	}
	// Canary proof with a proof value supplied on one
	// side only is unbound, mirroring ConfirmTwiceBound.
	canaryWithProof := gqlCanaryRun(body)
	canaryWithProof.ProofValue = value
	out = ConfirmTwiceGraphQL(canaryWithProof, gqlCanaryRun(body))
	if out.Decision.Rule != RuleProofValueUnbound || out.Decision.Reportable {
		t.Fatalf("one-sided canary proof accepted: %+v", out.Decision)
	}
}

func TestGraphQLBindingNeverEchoesRawValues(t *testing.T) {
	const secret = "sk-live-verysecretvalue"
	const victim = "victim-object-98765"
	// Secret-looking variable values and the object ID
	// appear in no reason, error or outcome field.
	first := gqlEnv(`query Q($id: ID!) { order(id: $id) { id } }`,
		`{"id":"`+victim+`","access_token":"`+secret+`"}`)
	second := gqlEnv(`query Q($id: ID!) { order(id: $id) { id } }`,
		`{"id":"other-object-12345","access_token":"`+secret+`"}`)
	out := ConfirmTwiceGraphQL(gqlCanaryRun(first), gqlCanaryRun(second))
	for _, raw := range []string{secret, victim, "other-object-12345", "access_token"} {
		if strings.Contains(out.Decision.Reason, raw) {
			t.Errorf("mismatch reason leaks %q: %q", raw, out.Decision.Reason)
		}
	}
	// Success reason is hash-only too.
	out = ConfirmTwiceGraphQL(gqlCanaryRun(first), gqlCanaryRun(first))
	if !out.Decision.Reportable {
		t.Fatalf("identical secret-carrying pair not reportable: %+v", out.Decision)
	}
	for _, raw := range []string{secret, victim} {
		if strings.Contains(out.Decision.Reason, raw) ||
			strings.Contains(out.Binding.Hash, raw) {
			t.Errorf("success outcome leaks %q: %+v", raw, out)
		}
	}
	// Bind errors are generic even when the body is
	// stuffed with secrets and IDs.
	_, err := BindGraphQLRequest(gqlBoundEndpoint,
		`{"query":"{ order(id: \"`+victim+`\") { id } }","variables":{"access_token":"`+secret+`","access_token":"x"}}`)
	if err == nil {
		t.Fatal("duplicate-key secret body bound")
	}
	for _, raw := range []string{secret, victim} {
		if strings.Contains(err.Error(), raw) {
			t.Errorf("bind error leaks %q: %v", raw, err)
		}
	}
}

func TestGraphQLIDAndCredentialKeyShapes(t *testing.T) {
	for _, key := range []string{
		"id", "ids", "node", "nodes", "uuid", "guid", "pk",
		"orderId", "orderID", "orderIds", "owner_id", "owner_ids",
		"objectId", "object_id", "userUuid", "id_list", "orderKey",
	} {
		if !isGraphQLIDKey(key) {
			t.Errorf("isGraphQLIDKey(%q) = false, want true", key)
		}
	}
	for _, key := range []string{
		"valid", "grid", "monkey", "identity", "name", "token", "key", "view",
	} {
		if isGraphQLIDKey(key) {
			t.Errorf("isGraphQLIDKey(%q) = true, want false", key)
		}
	}
	for _, key := range []string{
		"password", "userPassword", "client_secret", "api_key",
		"access_token", "authorization", "session_id",
	} {
		if !isGraphQLCredentialKey(key) {
			t.Errorf("isGraphQLCredentialKey(%q) = false, want true", key)
		}
	}
	// A bare token/key can name the object and must bind.
	for _, key := range []string{"token", "key", "shareToken", "secretId"} {
		if isGraphQLCredentialKey(key) {
			t.Errorf("isGraphQLCredentialKey(%q) = true, want false", key)
		}
	}
}
