package gqllab

// 2026-12-22 extra wave 2C: parser complexity/DoS and
// directive handling. The 64 KiB body cap bounds linear
// work, but recursive descent (values, selections,
// types), fragment-spread chains and per-fragment
// validation budgets were unbounded or reset per
// fragment, and directive validation only covered the
// selected operation's reachable selections — unknown
// or ill-typed directives in an unused root fragment
// or an unselected operation rode along unexamined,
// unlike every other document-level validation here.

import (
	"fmt"
	"strings"
	"testing"
)

func TestParserDepthCapRefusesDeepDocuments(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	deepInline := `query { node(id: "` + GlobalID("1") + `") { ` +
		strings.Repeat("... { ", 500) + "body " + strings.Repeat("} ", 500) + "} }"
	deepRootInline := `query { ` +
		strings.Repeat("... @skip(if: false) { ", 200) +
		`node(id: "` + GlobalID("1") + `") { body } ` +
		strings.Repeat("} ", 200) + "}"
	deepValue := `query { nodes(ids: ` +
		strings.Repeat("[", 500) + `"` + GlobalID("1") + `"` +
		strings.Repeat("]", 500) + `) { body } }`
	deepType := `query($x: ` + strings.Repeat("[", 500) + "ID" +
		strings.Repeat("]", 500) + `) { __typename }`
	for name, q := range map[string]string{
		"deep nested inline fragments": deepInline,
		"deep root inline directives":  deepRootInline,
		"deep list value":              deepValue,
		"deep list type":               deepType,
	} {
		_, out := postLab(t, ts, bobAuth, `{"query":`+jsonString(q)+`}`)
		if strings.Contains(out, srv.AliceMarker) ||
			strings.Contains(out, `"__typename":"Query"`) ||
			!strings.Contains(out, "validation failed") {
			t.Errorf("%s not refused at parse: %.200s", name, out)
		}
	}
	if srv.Requests["node"] != 0 || srv.Requests["nodes"] != 0 {
		t.Fatalf("deep documents executed resolvers: %v", srv.Requests)
	}
	// Ordinary nesting still executes: inline
	// fragments, a list type and a list value.
	q := `query($ids: [[ID!]!]) { node(id: "` + GlobalID("1") + `") { ` +
		strings.Repeat("... { ", 10) + "body " + strings.Repeat("} ", 10) + "} }"
	_, out := postLab(t, ts, bobAuth,
		`{"query":`+jsonString(q)+`,"variables":{"ids":[["`+GlobalID("1")+`"]]}}`)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("moderately nested document must execute: %.200s", out)
	}
}

func TestFragmentChainDepthCap(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	var b strings.Builder
	b.WriteString(`query { node(id: "` + GlobalID("1") + `") { ...F0 } } `)
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, "fragment F%d on Document { ...F%d } ", i, i+1)
	}
	b.WriteString(`fragment F200 on Document { body }`)
	_, out := postLab(t, ts, bobAuth, `{"query":`+jsonString(b.String())+`}`)
	if strings.Contains(out, srv.AliceMarker) || srv.Requests["node"] != 0 {
		t.Fatalf("200-deep fragment chain executed: %.200s", out)
	}
	// A short chain is ordinary GraphQL and executes.
	b.Reset()
	b.WriteString(`query { node(id: "` + GlobalID("1") + `") { ...F0 } } `)
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&b, "fragment F%d on Document { ...F%d } ", i, i+1)
	}
	b.WriteString(`fragment F10 on Document { body }`)
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(b.String())+`}`)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("short fragment chain must execute: %.200s", out)
	}
}

// Validating every unused fragment with a fresh
// selection budget multiplies work by the fragment
// count: many moderate chains, each valid alone,
// must share one per-operation validation budget.
func TestUnusedFragmentValidationBudgetShared(t *testing.T) {
	_, ts := labServer(t, Vulnerable)
	chain := func(b *strings.Builder, prefix string, n int) {
		for i := 0; i < n; i++ {
			fmt.Fprintf(b, "fragment %sF%d on Document { ...%sF%d } ", prefix, i, prefix, i+1)
		}
		fmt.Fprintf(b, "fragment %sF%d on Document { id } ", prefix, n)
	}
	// One moderate unused chain executes.
	var one strings.Builder
	one.WriteString(`query { __typename } `)
	chain(&one, "A", 60)
	_, out := postLab(t, ts, bobAuth, `{"query":`+jsonString(one.String())+`}`)
	if !strings.Contains(out, `"__typename":"Query"`) {
		t.Fatalf("single unused chain must execute: %.200s", out)
	}
	// Twenty such chains: each fragment re-walks its
	// chain, so a per-fragment budget allows ~36k
	// validation visits (plus seen-map copies) from
	// one 64 KiB document. Refused whole instead.
	var many strings.Builder
	many.WriteString(`query { __typename } `)
	for c := 0; c < 20; c++ {
		chain(&many, fmt.Sprintf("C%d", c), 60)
	}
	if many.Len() > 64<<10 {
		t.Fatalf("fixture exceeds body cap: %d bytes", many.Len())
	}
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(many.String())+`}`)
	if strings.Contains(out, `"__typename":"Query"`) ||
		!strings.Contains(out, "too complex") {
		t.Fatalf("unused-fragment amplification not refused: %.200s", out)
	}
}

func TestDirectivesValidatedDocumentWide(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	cases := map[string]struct{ query, op string }{
		"unknown directive in unused root fragment": {
			`query { __typename } fragment Q on Query { node(id: "` + GlobalID("1") + `") @cached { body } }`, ""},
		"string condition in unused root fragment": {
			`query { __typename } fragment Q on Query { node(id: "` + GlobalID("1") + `") @skip(if: "yes") { body } }`, ""},
		"missing condition in unused root fragment": {
			`query { __typename } fragment Q on Query { node(id: "` + GlobalID("1") + `") @skip { body } }`, ""},
		"unknown nested directive in unused root fragment": {
			`query { __typename } fragment Q on Query { node(id: "` + GlobalID("1") + `") { body @cached } }`, ""},
		"enum condition in unused fragment": {
			`query { __typename } fragment F on Document { body @skip(if: yes) }`, ""},
		"unknown directive in unselected operation": {
			`query A { __typename } query B { node(id: "` + GlobalID("1") + `") @cached { body } }`, "A"},
		"numeric condition in unselected operation": {
			`query A { __typename } query B { node(id: "` + GlobalID("1") + `") @include(if: 1) { body } }`, "A"},
		"unknown nested directive in unselected operation": {
			`query A { __typename } query B { node(id: "` + GlobalID("1") + `") { body @cached } }`, "A"},
	}
	for name, c := range cases {
		body := `{"query":` + jsonString(c.query)
		if c.op != "" {
			body += `,"operationName":"` + c.op + `"`
		}
		body += `}`
		_, out := postLab(t, ts, bobAuth, body)
		if strings.Contains(out, srv.AliceMarker) ||
			strings.Contains(out, `"__typename":"Query"`) {
			t.Errorf("%s executed: %.200s", name, out)
		}
	}
	if srv.Requests["node"] != 0 {
		t.Fatalf("directive-refused fields executed: %v", srv.Requests)
	}
	// Well-formed directives in an unused root
	// fragment and an unselected operation do not
	// block the selected operation.
	q := `query A { __typename } query B { node(id: "` + GlobalID("1") +
		`") @skip(if: true) { body } } fragment Q on Query { node(id: "` +
		GlobalID("1") + `") @include(if: false) { body } }`
	_, out := postLab(t, ts, bobAuth,
		`{"query":`+jsonString(q)+`,"operationName":"A"}`)
	if !strings.Contains(out, `"__typename":"Query"`) ||
		strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("well-formed unused directives must not block: %.200s", out)
	}
}
