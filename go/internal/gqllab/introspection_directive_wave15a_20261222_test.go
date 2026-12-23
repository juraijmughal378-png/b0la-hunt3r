package gqllab

// Wave15A (2026-12-22 evening): introspection/directive
// hardening. The lab models an endpoint that left
// discovery on, so the document real discovery tooling
// sends — the standard getIntrospectionQuery shape
// (description, fields(includeDeprecated:), inputFields,
// interfaces, enumValues, possibleTypes, ofType,
// directive args/isRepeatable, subscriptionType) — must
// answer like a real server, not refuse on the first
// standard field or silently omit types[].fields.
// Directive conditions must also respect the declared
// variable type: @skip(if: $show) with $show declared
// String is a validation error even when the envelope
// supplies a JSON boolean. None of this may leak a
// marker, execute a sibling mutation, or count a
// skipped introspection field.

import (
	"encoding/json"
	"strings"
	"testing"
)

// standardIntrospection is the getIntrospectionQuery
// shape (graphql-js), trimmed of TypeRef nesting depth
// only where the lab's named-type simplification applies.
const standardIntrospection = `query IntrospectionQuery {
  __schema {
    description
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types { ...FullType }
    directives {
      name description locations isRepeatable
      args { ...InputValue }
    }
  }
}
fragment FullType on __Type {
  kind name description
  fields(includeDeprecated: true) {
    name description
    args { ...InputValue }
    type { ...TypeRef }
    isDeprecated deprecationReason
  }
  inputFields { ...InputValue }
  interfaces { ...TypeRef }
  enumValues(includeDeprecated: true) {
    name description isDeprecated deprecationReason
  }
  possibleTypes { ...TypeRef }
}
fragment InputValue on __InputValue {
  name description
  type { ...TypeRef }
  defaultValue
}
fragment TypeRef on __Type {
  kind name
  ofType { kind name ofType { kind name ofType { kind name } } }
}`

func TestWave15AStandardIntrospectionQueryAnswers(t *testing.T) {
	for _, mode := range []Mode{Vulnerable, Defended, Partial} {
		srv, ts := labServer(t, mode)
		body, _ := json.Marshal(map[string]any{"query": standardIntrospection})
		_, out := postLab(t, ts, bobAuth, string(body))
		if strings.Contains(out, srv.AliceMarker) || strings.Contains(out, srv.BobMarker) {
			t.Fatalf("%s: introspection leaked a marker", mode)
		}
		var decoded struct {
			Data struct {
				Schema struct {
					QueryType struct {
						Name string `json:"name"`
					} `json:"queryType"`
					SubscriptionType any `json:"subscriptionType"`
					Types            []struct {
						Kind   string `json:"kind"`
						Name   string `json:"name"`
						Fields []struct {
							Name string `json:"name"`
							Args []struct {
								Name string `json:"name"`
								Type struct {
									Kind   string `json:"kind"`
									Name   any    `json:"name"`
									OfType *struct {
										Kind string `json:"kind"`
										Name string `json:"name"`
									} `json:"ofType"`
								} `json:"type"`
							} `json:"args"`
						} `json:"fields"`
						InputFields []struct {
							Name string `json:"name"`
						} `json:"inputFields"`
						Interfaces []struct {
							Name string `json:"name"`
						} `json:"interfaces"`
						EnumValues []struct {
							Name string `json:"name"`
						} `json:"enumValues"`
						PossibleTypes []struct {
							Name string `json:"name"`
						} `json:"possibleTypes"`
					} `json:"types"`
					Directives []struct {
						Name         string   `json:"name"`
						Locations    []string `json:"locations"`
						IsRepeatable bool     `json:"isRepeatable"`
						Args         []struct {
							Name         string `json:"name"`
							DefaultValue any    `json:"defaultValue"`
						} `json:"args"`
					} `json:"directives"`
				} `json:"__schema"`
			} `json:"data"`
			Errors []any `json:"errors"`
		}
		if err := json.Unmarshal([]byte(out), &decoded); err != nil {
			t.Fatalf("%s: decode: %v (%s)", mode, err, out)
		}
		if len(decoded.Errors) > 0 {
			t.Fatalf("%s: standard introspection refused: %s", mode, out)
		}
		schema := decoded.Data.Schema
		if schema.QueryType.Name != "Query" || schema.SubscriptionType != nil {
			t.Fatalf("%s: queryType/subscriptionType wrong: %s", mode, out)
		}
		byName := map[string]int{}
		for i, typ := range schema.Types {
			byName[typ.Name] = i
		}
		// types[].fields must be populated, not omitted:
		// a walker that only reads types[] (never
		// queryType) still enumerates the root fields.
		qi, ok := byName["Query"]
		if !ok {
			t.Fatalf("%s: Query missing from types: %s", mode, out)
		}
		var queryFields []string
		for _, f := range schema.Types[qi].Fields {
			queryFields = append(queryFields, f.Name)
			if f.Name == "document" {
				if len(f.Args) != 1 || f.Args[0].Name != "id" ||
					f.Args[0].Type.Kind != "NON_NULL" || f.Args[0].Type.Name != nil ||
					f.Args[0].Type.OfType == nil || f.Args[0].Type.OfType.Name != "ID" {
					t.Fatalf("%s: document(id:) arg type not ID!: %+v", mode, f.Args)
				}
			}
		}
		for _, want := range []string{"document", "node", "nodes", "searchDocuments"} {
			found := false
			for _, got := range queryFields {
				found = found || got == want
			}
			if !found {
				t.Fatalf("%s: types[Query].fields missing %s (%v)", mode, want, queryFields)
			}
		}
		// Input object, interface implementation and the
		// introspection types themselves are walkable.
		ui, ok := byName["UpdateDocumentInput"]
		if !ok || len(schema.Types[ui].InputFields) != 3 {
			t.Fatalf("%s: UpdateDocumentInput inputFields: %s", mode, out)
		}
		di, ok := byName["Document"]
		if !ok || len(schema.Types[di].Interfaces) != 1 ||
			schema.Types[di].Interfaces[0].Name != "Node" {
			t.Fatalf("%s: Document interfaces: %s", mode, out)
		}
		ni, ok := byName["Node"]
		if !ok || schema.Types[ni].Kind != "INTERFACE" ||
			len(schema.Types[ni].PossibleTypes) != 1 ||
			schema.Types[ni].PossibleTypes[0].Name != "Document" {
			t.Fatalf("%s: Node possibleTypes: %s", mode, out)
		}
		for _, want := range []string{"__Schema", "__Type", "__Field", "__InputValue", "__EnumValue", "__Directive"} {
			if _, ok := byName[want]; !ok {
				t.Fatalf("%s: types missing %s", mode, want)
			}
		}
		// Directive definitions: executable locations are
		// FIELD (not FIELD_DEFINITION), args are present,
		// and @deprecated carries its default reason.
		dirs := map[string]int{}
		for i, d := range schema.Directives {
			dirs[d.Name] = i
		}
		for _, name := range []string{"skip", "include"} {
			i, ok := dirs[name]
			if !ok {
				t.Fatalf("%s: directive %s missing", mode, name)
			}
			locs := strings.Join(schema.Directives[i].Locations, ",")
			if locs != "FIELD,FRAGMENT_SPREAD,INLINE_FRAGMENT" {
				t.Fatalf("%s: @%s locations %q", mode, name, locs)
			}
			if len(schema.Directives[i].Args) != 1 || schema.Directives[i].Args[0].Name != "if" {
				t.Fatalf("%s: @%s args %+v", mode, name, schema.Directives[i].Args)
			}
		}
		if i, ok := dirs["deprecated"]; !ok ||
			len(schema.Directives[i].Args) != 1 ||
			schema.Directives[i].Args[0].DefaultValue != `"No longer supported"` {
			t.Fatalf("%s: @deprecated definition: %s", mode, out)
		}
	}
}

func TestWave15AIntrospectionTypeByNameVariants(t *testing.T) {
	srv, ts := labServer(t, Defended)
	cases := []struct {
		name, query string
		want        []string
	}{
		{"introspection type itself", `query { __type(name: "__Type") { name kind fields { name } } }`,
			[]string{`"name":"__Type"`, `"kind":"OBJECT"`, `"name":"inputFields"`, `"name":"ofType"`}},
		{"enum type", `query { __type(name: "__TypeKind") { name kind enumValues { name } fields { name } } }`,
			[]string{`"kind":"ENUM"`, `"name":"OBJECT"`, `"name":"INPUT_OBJECT"`, `"fields":null`}},
		{"directive location enum", `query { __type(name: "__DirectiveLocation") { enumValues { name } } }`,
			[]string{`"name":"FIELD"`, `"name":"FRAGMENT_SPREAD"`, `"name":"INLINE_FRAGMENT"`}},
		{"input object", `query { __type(name: "UpdateDocumentInput") { kind inputFields { name type { kind ofType { name } } defaultValue } fields { name } } }`,
			[]string{`"kind":"INPUT_OBJECT"`, `"name":"ownerId"`, `"fields":null`}},
		{"scalar nulls", `query { __type(name: "String") { name kind description fields { name } inputFields { name } interfaces { name } enumValues { name } possibleTypes { name } ofType { name } } }`,
			[]string{`"description":null`, `"fields":null`, `"inputFields":null`, `"interfaces":null`,
				`"enumValues":null`, `"possibleTypes":null`, `"ofType":null`}},
		{"field type fields walkable", `query { __schema { queryType { fields { name type { name fields { name } } } } } }`,
			[]string{`"name":"document"`, `"name":"body"`}},
		{"typename at every level", `query { __schema { __typename queryType { __typename fields { __typename args { __typename } type { __typename } } } directives { __typename args { __typename } } } }`,
			[]string{`"__typename":"__Schema"`, `"__typename":"__Type"`, `"__typename":"__Field"`,
				`"__typename":"__InputValue"`, `"__typename":"__Directive"`}},
	}
	for _, c := range cases {
		body, _ := json.Marshal(map[string]any{"query": c.query})
		_, out := postLab(t, ts, bobAuth, string(body))
		if strings.Contains(out, srv.AliceMarker) || strings.Contains(out, `"errors"`) {
			t.Errorf("%s: %s", c.name, out)
			continue
		}
		for _, want := range c.want {
			if !strings.Contains(out, want) {
				t.Errorf("%s: missing %s in %s", c.name, want, out)
			}
		}
	}
	// A marker-shaped __type name is not reflected back.
	body, _ := json.Marshal(map[string]any{
		"query":     `query($n: String!) { __type(name: $n) { name } }`,
		"variables": map[string]any{"n": srv.AliceMarker},
	})
	_, out := postLab(t, ts, bobAuth, string(body))
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, `"__type":null`) {
		t.Fatalf("marker __type name reflected: %s", out)
	}
}

func TestWave15AIntrospectionArgumentRefusals(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	refused := []struct{ name, body string }{
		{"includeDeprecated non-bool", `{"query":"query { __type(name: \"Document\") { fields(includeDeprecated: \"yes\") { name } } }"}`},
		{"includeDeprecated unknown sibling arg", `{"query":"query { __type(name: \"Document\") { fields(includeDeprecated: true, bogus: true) { name } } }"}`},
		{"arg on plain field", `{"query":"query { __schema { types(bogus: true) { name } } }"}`},
		{"includeDeprecated on types", `{"query":"query { __schema { types(includeDeprecated: true) { name } } }"}`},
		{"missing includeDeprecated variable", `{"query":"query($d: Boolean!) { __type(name: \"Document\") { fields(includeDeprecated: $d) { name } } }"}`},
		{"non-bool includeDeprecated variable", `{"query":"query($d: Boolean!) { __type(name: \"Document\") { fields(includeDeprecated: $d) { name } } }","variables":{"d":"yes"}}`},
		{"string-declared includeDeprecated variable", `{"query":"query($d: String!) { __type(name: \"Document\") { fields(includeDeprecated: $d) { name } } }","variables":{"d":true}}`},
		{"unknown introspection field beside delete-shaped alias", `{"query":"query { __schema { bogus } }"}`},
	}
	for _, c := range refused {
		_, out := postLab(t, ts, bobAuth, c.body)
		if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, `"errors"`) ||
			strings.Contains(out, `"__schema":{`) || strings.Contains(out, `"__type":{`) {
			t.Errorf("%s: not refused cleanly: %s", c.name, out)
		}
	}
	// includeDeprecated via a Boolean variable (and a
	// Boolean default) executes.
	for _, body := range []string{
		`{"query":"query($d: Boolean!) { __type(name: \"Document\") { fields(includeDeprecated: $d) { name } } }","variables":{"d":false}}`,
		`{"query":"query($d: Boolean = true) { __type(name: \"__TypeKind\") { enumValues(includeDeprecated: $d) { name } } }"}`,
	} {
		_, out := postLab(t, ts, bobAuth, body)
		if strings.Contains(out, `"errors"`) || !strings.Contains(out, `"name":"body"`) && !strings.Contains(out, `"name":"OBJECT"`) {
			t.Fatalf("valid includeDeprecated refused: %s", out)
		}
	}
}

func TestWave15ADirectiveVariableDeclaredType(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	id := GlobalID("1")
	refused := []struct{ name, body string }{
		{"string-declared skip variable, bool supplied",
			`{"query":"query($show: String!) { node(id: \"` + id + `\") @skip(if: $show) { body } }","variables":{"show":true}}`},
		{"int-declared include variable, bool supplied",
			`{"query":"query($show: Int!) { node(id: \"` + id + `\") @include(if: $show) { body } }","variables":{"show":true}}`},
		{"list-declared skip variable",
			`{"query":"query($show: [Boolean!]!) { node(id: \"` + id + `\") @skip(if: $show) { body } }","variables":{"show":[true]}}`},
		{"string-declared nested skip variable",
			`{"query":"query($show: String!) { node(id: \"` + id + `\") { body @skip(if: $show) } }","variables":{"show":false}}`},
		{"string-declared fragment-spread skip variable",
			`{"query":"query($show: String!) { node(id: \"` + id + `\") { ...F @skip(if: $show) } } fragment F on Document { body }","variables":{"show":false}}`},
		{"string-declared introspection skip variable",
			`{"query":"query($show: String!) { __schema @skip(if: $show) { queryType { name } } }","variables":{"show":false}}`},
	}
	for _, c := range refused {
		_, out := postLab(t, ts, bobAuth, c.body)
		if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, `"errors"`) ||
			strings.Contains(out, `"__schema":{`) {
			t.Errorf("%s: not refused cleanly: %s", c.name, out)
		}
	}
	if got := srv.RequestCount("node"); got != 0 {
		t.Fatalf("refused directive documents executed node %d times", got)
	}
	// A refused directive beside a mutation must not let
	// the mutation run (validation before execution).
	_, out := postLab(t, ts, bobAuth,
		`{"query":"mutation($show: String!) { deleteDocument(id: \"`+id+`\") @skip(if: $show) { deleted } }","variables":{"show":false}}`)
	if !strings.Contains(out, `"errors"`) || strings.Contains(out, `"deleted":true`) {
		t.Fatalf("string-declared directive mutation: %s", out)
	}
	_, out = postLab(t, ts, "Bearer "+aliceToken,
		`{"query":"query { document(id: \"`+id+`\") { body } }"}`)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("document deleted despite directive refusal: %s", out)
	}
	// Boolean-declared (nullable and non-null, defaulted)
	// directive variables still execute normally.
	for _, body := range []string{
		`{"query":"query($show: Boolean!) { node(id: \"` + id + `\") @include(if: $show) { body } }","variables":{"show":true}}`,
		`{"query":"query($show: Boolean) { node(id: \"` + id + `\") @skip(if: $show) { body } }","variables":{"show":false}}`,
		`{"query":"query($show: Boolean! = true) { node(id: \"` + id + `\") @include(if: $show) { body } }"}`,
	} {
		_, out := postLab(t, ts, bobAuth, body)
		if !strings.Contains(out, srv.AliceMarker) {
			t.Fatalf("valid Boolean directive variable refused: %s", out)
		}
	}
}

func TestWave15AIntrospectionExpansionBudget(t *testing.T) {
	srv, ts := labServer(t, Defended)
	// types -> fields -> type -> fields ... multiplies
	// per type and per field: a short document must not
	// expand into an unbounded payload. Refused whole,
	// sibling read does not execute.
	inner := "name"
	for i := 0; i < 8; i++ {
		inner = "fields { type { " + inner + " } }"
	}
	q := "query { node(id: \"" + GlobalID("2") + "\") { body } __schema { types { " + inner + " } } }"
	body, _ := json.Marshal(map[string]any{"query": q})
	before := srv.RequestCount("node")
	_, out := postLab(t, ts, bobAuth, string(body))
	if !strings.Contains(out, "too complex") || strings.Contains(out, srv.BobMarker) ||
		srv.RequestCount("node") != before {
		t.Fatalf("introspection expansion not refused: %.300s", out)
	}
	// A shallow version of the same shape still answers.
	q = `query { __schema { types { fields { type { name } } } } }`
	body, _ = json.Marshal(map[string]any{"query": q})
	_, out = postLab(t, ts, bobAuth, string(body))
	if strings.Contains(out, `"errors"`) || !strings.Contains(out, `"name":"Document"`) {
		t.Fatalf("shallow introspection walk refused: %.300s", out)
	}
}

func TestWave15ADirectiveGatedIntrospectionAndSiblings(t *testing.T) {
	srv, ts := labServer(t, Defended)
	// Skipped introspection beside a live field: the
	// sibling executes, introspection does not count.
	before := srv.RequestCount("__schema")
	_, out := postLab(t, ts, bobAuth,
		`{"query":"query { __typename __schema @skip(if: true) { queryType { name } } t: __type(name: \"Document\") @include(if: false) { name } }"}`)
	if !strings.Contains(out, `"__typename":"Query"`) || strings.Contains(out, "__schema") ||
		strings.Contains(out, `"t":`) || srv.RequestCount("__schema") != before {
		t.Fatalf("directive-gated introspection: %s", out)
	}
	// Nested directive inside introspection suppresses
	// only that branch.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { __schema { queryType @skip(if: true) { name } mutationType { name } directives @include(if: false) { name } } }"}`)
	if strings.Contains(out, "queryType") || strings.Contains(out, "directives") ||
		!strings.Contains(out, `"mutationType":{"name":"Mutation"}`) {
		t.Fatalf("nested introspection directives: %s", out)
	}
	// Unknown directive inside introspection refuses the
	// whole operation; a sibling read does not execute.
	before = srv.RequestCount("node")
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { __schema { queryType { name @cached } } node(id: \"`+GlobalID("1")+`\") { body } }"}`)
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, "unknown directive") ||
		srv.RequestCount("node") != before {
		t.Fatalf("unknown nested introspection directive: %s", out)
	}
	// @deprecated is definition-only: using it on an
	// executable field refuses, introspection listing it
	// does not make it executable.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { node(id: \"`+GlobalID("1")+`\") @deprecated(reason: \"x\") { body } }"}`)
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, "unknown directive") {
		t.Fatalf("@deprecated on executable field: %s", out)
	}
	// Root fragment spread directive gates introspection
	// and the read together.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { ...Q @skip(if: true) __typename } fragment Q on Query { __schema { queryType { name } } node(id: \"`+GlobalID("1")+`\") { body } }"}`)
	if strings.Contains(out, "__schema") || strings.Contains(out, srv.AliceMarker) ||
		!strings.Contains(out, `"__typename":"Query"`) {
		t.Fatalf("root-spread directive gating: %s", out)
	}
}
