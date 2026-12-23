package readbody

import "testing"

// Wave 7B (template injection): a read leg is an inert
// snapshot, so template-engine payloads must not ride it
// in any carrier — QUERY filter values/keys, GraphQL
// variables, or GraphQL string arguments. A server that
// renders a search term / filter value through Jinja,
// Twig, ERB, EL or Thymeleaf would otherwise execute the
// payload during what was supposed to be a read. Encoded
// spellings (JSON \u, GraphQL \u, percent, HTML entity)
// decode to the same delimiters before rendering.
func TestWave7BTemplateInjectionRefused(t *testing.T) {
	unsafe := []struct{ method, body string }{
		{"QUERY", `{"q":"{{7*7}}"}`},
		{"QUERY", `{"q":"{{ config.items() }}"}`},
		{"QUERY", `{"filter":{"q":"{% if x %}y{% endif %}"}}`},
		{"QUERY", `{"q":"${7*7}"}`},
		{"QUERY", `{"q":"#{7*7}"}`},
		{"QUERY", `{"q":"<%= 7*7 %>"}`},
		{"QUERY", `{"q":"*{7*7}"}`},
		{"QUERY", `{"q":"[[${7*7}]]"}`},
		{"QUERY", `{"{{7*7}}":"x"}`},
		{"QUERY", `[{"q":"{{7*7}}"}]`},
		{"QUERY", `{"action":"{{7*7}}"}`},
		// JSON-escaped delimiters decode before rendering.
		{"QUERY", `{"q":"\u007b\u007b7*7\u007d\u007d"}`},
		// Percent / entity spellings a decoding server renders.
		{"QUERY", `{"q":"%7B%7B7*7%7D%7D"}`},
		{"QUERY", `{"q":"&#123;&#123;7*7&#125;&#125;"}`},
		// GraphQL variables are data the server may render.
		{"POST", `{"query":"query($q: String) { search(q: $q) { id } }","variables":{"q":"{{7*7}}"}}`},
		{"POST", `{"query":"{ me }","variables":{"filter":{"q":"${7*7}"}}}`},
		// GraphQL string / block-string arguments.
		{"POST", `{"query":"{ search(q: \"{{7*7}}\") { id } }"}`},
		{"POST", "{\"query\":\"{ search(q: \\\"\\\"\\\"{{7*7}}\\\"\\\"\\\") { id } }\"}"},
		// GraphQL \u escape inside the string literal.
		{"POST", `{"query":"{ search(q: \"\\u007b\\u007b7*7\\u007d\\u007d\") { id } }"}`},
	}
	for _, tc := range unsafe {
		if IsSafeReadBody(tc.method, tc.body) {
			t.Errorf("IsSafeReadBody(%s, %s) = true, want false (template payload)", tc.method, tc.body)
		}
	}
	if IsGraphQLQueryBody(`{"query":"{ search(q: \"{{7*7}}\") { id } }"}`) {
		t.Error("IsGraphQLQueryBody accepted template payload in string argument")
	}
}

// Wave 7B (inert lookalikes stay): single braces, a bare
// dollar/hash and bracketed words are ordinary filter
// text, and a template spelling inside a GraphQL comment
// renders nothing.
func TestWave7BTemplateLookalikesKept(t *testing.T) {
	safe := []struct{ method, body string }{
		{"QUERY", `{"q":"price $5 #sale [draft] {single} 100%"}`},
		{"QUERY", `{"q":"a+b"}`},
		{"POST", `{"query":"# {{7*7}} in a comment\n{ me { id } }"}`},
		{"POST", `{"query":"{ search(q: \"mutation notes\") { id } }"}`},
		{"POST", `{"query":"query($id: ID!) { node(id: $id) { id } }","variables":{"id":"42"}}`},
		{"POST", `{"query":"{ me }","variables":null}`},
	}
	for _, tc := range safe {
		if !IsSafeReadBody(tc.method, tc.body) {
			t.Errorf("IsSafeReadBody(%s, %s) = false, want true", tc.method, tc.body)
		}
	}
}

// Wave 7B (malformed GraphQL): a definition keyword with
// no selection set, stray words/symbols after the
// operation, an empty selection set, or a fragment on the
// Mutation/Subscription root type is not a query a strict
// gate may approve — a lax server reinterpreting the
// trailing text is exactly the differential this gate
// exists to refuse.
func TestWave7BMalformedGraphQLRefused(t *testing.T) {
	for _, body := range []string{
		`{"query":"query"}`,
		`{"query":"query Foo"}`,
		`{"query":"query Foo @cached"}`,
		`{"query":"query { me } trailing"}`,
		`{"query":"query { me } 123"}`,
		`{"query":"query { me } @cached"}`,
		`{"query":"query { me } (x: 1)"}`,
		`{"query":"query { me } ...F"}`,
		`{"query":"query { me } $x"}`,
		`{"query":"query {}"}`,
		`{"query":"{}"}`,
		`{"query":"query { me } fragment F on User"}`,
		`{"query":"query { ...F } fragment F on Mutation { deleteNote }"}`,
		`{"query":"query { ...F } fragment F on Subscription { noteChanged }"}`,
	} {
		if IsGraphQLQueryBody(body) {
			t.Errorf("IsGraphQLQueryBody(%s) = true, want false", body)
		}
	}
	// Directives and variable definitions before the
	// selection set are ordinary query shape and stay.
	for _, body := range []string{
		`{"query":"query Foo($id: ID! = \"x\", $tags: [String!]!) @cached(ttl: 60) { node(id: $id) { id } }"}`,
		`{"query":"query { node { ...F } } fragment F on Document @include(if: true) { id }"}`,
		`{"query":"query($mode: Mode = mutation) { me { id } }"}`,
	} {
		if !IsGraphQLQueryBody(body) {
			t.Errorf("IsGraphQLQueryBody(%s) = false, want true", body)
		}
	}
}

// Wave 7B (variables hygiene): duplicate keys inside
// variables are the same first-wins/last-wins parser
// differential the QUERY filter path already refuses, and
// a non-object variables carrier (stringified JSON some
// servers re-parse) must not smuggle a second document.
func TestWave7BVariablesHygiene(t *testing.T) {
	for _, body := range []string{
		`{"query":"query($id: ID!) { node(id: $id) { id } }","variables":{"id":"1","id":"2"}}`,
		`{"query":"{ me }","variables":{"filter":{"id":1,"id":2}}}`,
		`{"query":"{ me }","variables":"{\"id\":1}"}`,
		`{"query":"{ me }","variables":[{"id":1}]}`,
		`{"query":"{ me }","variables":42}`,
	} {
		if IsGraphQLQueryBody(body) {
			t.Errorf("IsGraphQLQueryBody(%s) = true, want false", body)
		}
	}
}
