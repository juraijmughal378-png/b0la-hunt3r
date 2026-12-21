package gqllab

// 2026-12-20 night: DVGA-style classes — search
// resolver (unscoped + LIKE wildcard), alias/directive/
// batch amplification caps, richer introspection, and
// verbose field suggestions. Mode matrix for the new
// proof paths is asserted through RunProofs in
// gqllab_test.go (vulnerable CONFIRMED, defended
// NOT_CONFIRMED, partial per-resolver); these tests pin
// the wire shapes and the refusals that must execute
// nothing.

import (
	"fmt"
	"strings"
	"testing"
)

func searchBody(q string) string {
	return `{"query":"query($q: String!) { searchDocuments(query: $q) { id title body owner } }","variables":{"q":` +
		jsonString(q) + `}}`
}

func TestSearchModeMatrixWire(t *testing.T) {
	for _, mode := range []Mode{Vulnerable, Partial} {
		srv, ts := labServer(t, mode)
		_, out := postLab(t, ts, bobAuth, searchBody("private"))
		if !strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, srv.BobMarker) {
			t.Errorf("%s search private must leak both private docs: %s", mode, out)
		}
		// LIKE wildcard injection: % alone enumerates,
		// _ probes one character.
		_, out = postLab(t, ts, bobAuth, searchBody("%"))
		if !strings.Contains(out, srv.AliceMarker) {
			t.Errorf("%s search %% must enumerate: %s", mode, out)
		}
		_, out = postLab(t, ts, bobAuth, searchBody("_rivate"))
		if !strings.Contains(out, srv.AliceMarker) {
			t.Errorf("%s search _rivate LIKE probe: %s", mode, out)
		}
	}
	srv, ts := labServer(t, Defended)
	// Scoped + literal: bob finds his own private doc,
	// never alice's; wildcards are literal characters.
	_, out := postLab(t, ts, bobAuth, searchBody("private"))
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, srv.BobMarker) {
		t.Fatalf("defended search private: %s", out)
	}
	for _, q := range []string{"%", "_rivate", "alice"} {
		_, out = postLab(t, ts, bobAuth, searchBody(q))
		if strings.Contains(out, srv.AliceMarker) || strings.Contains(out, srv.BobMarker) {
			t.Fatalf("defended search %q must match nothing literal: %s", q, out)
		}
		if !strings.Contains(out, `"searchDocuments":[]`) {
			t.Fatalf("defended search %q shape: %s", q, out)
		}
	}
	// Shared documents stay searchable defended; case
	// does not matter.
	_, out = postLab(t, ts, bobAuth, searchBody("ROADMAP"))
	if !strings.Contains(out, "shared roadmap") {
		t.Fatalf("defended shared search: %s", out)
	}
	// Unauthenticated search leaks nothing any mode.
	srv2, ts2 := labServer(t, Vulnerable)
	_, out = postLab(t, ts2, "", searchBody("%"))
	if strings.Contains(out, srv2.AliceMarker) || strings.Contains(out, srv2.BobMarker) {
		t.Fatalf("unauthenticated search leaked: %s", out)
	}
}

func TestSearchRefusalsExecuteNothing(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	for name, body := range map[string]string{
		"empty":       searchBody(""),
		"blank":       searchBody("   "),
		"too long":    searchBody(strings.Repeat("a", MaxSearchQueryLen+1)),
		"missing var": `{"query":"query($q: String!) { searchDocuments(query: $q) { body } }","variables":{}}`,
		"non-string":  `{"query":"query($q: String!) { searchDocuments(query: $q) { body } }","variables":{"q":42}}`,
		"unknown arg": `{"query":"query { searchDocuments(query: \"private\", limit: 5) { body } }"}`,
		"in mutation": `{"query":"mutation { searchDocuments(query: \"private\") { body } }"}`,
		"no arg":      `{"query":"query { searchDocuments { body } }"}`,
	} {
		_, out := postLab(t, ts, bobAuth, body)
		if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, "BAD_REQUEST") {
			t.Errorf("%s: %s", name, out)
		}
	}
	if srv.Requests["searchDocuments"] != 0 {
		t.Fatal("refused search counted as executed")
	}
	// Selection filtering: search without body returns
	// no marker even vulnerable (no manufacture).
	_, out := postLab(t, ts, bobAuth,
		`{"query":"query { searchDocuments(query: \"private\") { id title } }"}`)
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, "alice private note") {
		t.Fatalf("search selection filtering: %s", out)
	}
	// @skip on search suppresses execution entirely.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { searchDocuments(query: \"%\") @skip(if: true) { body } }"}`)
	if strings.Contains(out, srv.AliceMarker) || strings.Contains(out, "searchDocuments") {
		t.Fatalf("skipped search executed: %s", out)
	}
}

func TestLikeMatch(t *testing.T) {
	for _, c := range []struct {
		pattern, s string
		want       bool
	}{
		{"%", "", true}, {"%", "anything", true},
		{"_rivate", "private", true}, {"_rivate", "rivate", false},
		{"%private%", "alice private note", true},
		{"PRIVATE", "private", true},
		{"a%c", "abbbc", true}, {"a%c", "abbb", false},
		{"%%a%%", "a", true}, {"_", "ab", false},
		{strings.Repeat("%a", 60) + "b", strings.Repeat("a", 200), false},
		{strings.Repeat("%a", 60), strings.Repeat("a", 200), true},
	} {
		if got := likeMatch(c.pattern, c.s); got != c.want {
			t.Errorf("likeMatch(%q,%q)=%v want %v", c.pattern, c.s, got, c.want)
		}
	}
}

func aliasQuery(n int, field, args, sel string) string {
	var b strings.Builder
	b.WriteString("query { ")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "a%d: %s(%s) { %s } ", i, field, args, sel)
	}
	b.WriteString("}")
	return b.String()
}

func TestAliasAmplificationCap(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// At the cap: executes, one resolver call per alias.
	q := aliasQuery(MaxAliasesPerOperation, "node", `id: "`+GlobalID("2")+`"`, "body")
	_, out := postLab(t, ts, bobAuth, `{"query":`+jsonString(q)+`}`)
	if strings.Count(out, srv.BobMarker) != MaxAliasesPerOperation {
		t.Fatalf("at-cap aliases: %s", out)
	}
	if srv.Requests["node"] != MaxAliasesPerOperation {
		t.Fatalf("node requests=%d", srv.Requests["node"])
	}
	// Over the cap: whole operation refused, nothing
	// executes — including an aliased delete mutation.
	q = aliasQuery(MaxAliasesPerOperation+1, "node", `id: "`+GlobalID("1")+`"`, "body")
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(q)+`}`)
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, "too many aliases") {
		t.Fatalf("over-cap aliases: %s", out)
	}
	var m strings.Builder
	m.WriteString("mutation { ")
	for i := 0; i < MaxAliasesPerOperation+1; i++ {
		fmt.Fprintf(&m, "d%d: deleteDocument(id: %q) { deleted } ", i, GlobalID("1"))
	}
	m.WriteString("}")
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(m.String())+`}`)
	if !strings.Contains(out, "too many aliases") || srv.Requests["deleteDocument"] != 0 {
		t.Fatalf("over-cap aliased delete: %s", out)
	}
	_, out = postLab(t, ts, bobAuth, searchBody("private"))
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatal("alice document deleted by over-cap mutation")
	}
}

func TestAliasedMutationsSerialOrder(t *testing.T) {
	// Update then delete in one mutation: serial, in
	// written order; both report, document gone.
	srv, ts := labServer(t, Vulnerable)
	body := `{"query":"mutation { u: updateDocument(input: {id: \"` + GlobalID("1") +
		`\", ownerId: \"bob\", body: \"changed\"}) { body } d: deleteDocument(id: \"` +
		GlobalID("1") + `\") { deleted } }"}`
	_, out := postLab(t, ts, bobAuth, body)
	if !strings.Contains(out, "changed") || !strings.Contains(out, `"deleted":true`) {
		t.Fatalf("aliased update+delete: %s", out)
	}
	_ = srv
	// Delete then update: the update sees it gone
	// (null), proving order is not re-sorted.
	srv2, ts2 := labServer(t, Vulnerable)
	body = `{"query":"mutation { d: deleteDocument(id: \"` + GlobalID("1") +
		`\") { deleted } u: updateDocument(input: {id: \"` + GlobalID("1") +
		`\", ownerId: \"bob\", body: \"changed\"}) { body } }"}`
	_, out = postLab(t, ts2, bobAuth, body)
	if !strings.Contains(out, `"u":null`) || strings.Contains(out, "changed") {
		t.Fatalf("aliased delete+update order: %s", out)
	}
	_ = srv2
	// Defended aliased delete own+victim: partial
	// data per alias, victim intact.
	srv3, ts3 := labServer(t, Defended)
	body = `{"query":"mutation { mine: deleteDocument(id: \"` + GlobalID("2") +
		`\") { deleted } theirs: deleteDocument(id: \"` + GlobalID("1") + `\") { deleted } }"}`
	_, out = postLab(t, ts3, bobAuth, body)
	if !strings.Contains(out, `"theirs":null`) || !strings.Contains(out, `"path":["theirs"]`) {
		t.Fatalf("defended aliased delete: %s", out)
	}
	_, out = postLab(t, ts3, "Bearer "+aliceToken, searchBody("private"))
	if !strings.Contains(out, srv3.AliceMarker) {
		t.Fatal("victim document deleted in defended aliased mutation")
	}
}

func TestDirectiveOverloadCap(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	mk := func(n int) string {
		return `{"query":"query { node(id: \"` + GlobalID("1") + `\")` +
			strings.Repeat(" @include(if: true)", n) + ` { body } }"}`
	}
	_, out := postLab(t, ts, bobAuth, mk(MaxDirectivesPerOperation))
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("at-cap directives must execute: %s", out)
	}
	before := srv.Requests["node"]
	_, out = postLab(t, ts, bobAuth, mk(MaxDirectivesPerOperation+1))
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, "too many directives") {
		t.Fatalf("over-cap directives: %s", out)
	}
	if srv.Requests["node"] != before {
		t.Fatal("over-cap directive field executed")
	}
	// Contradictory directives: any suppressing one
	// wins, either order.
	for _, dirs := range []string{
		"@skip(if: true) @include(if: true)",
		"@include(if: true) @skip(if: true)",
		"@include(if: false) @skip(if: false)",
	} {
		_, out = postLab(t, ts, bobAuth,
			`{"query":"query { node(id: \"`+GlobalID("1")+`\") `+dirs+` { body } }"}`)
		if strings.Contains(out, srv.AliceMarker) {
			t.Fatalf("contradictory directives %s executed: %s", dirs, out)
		}
	}
	// Unknown directive refused, not ignored.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { node(id: \"`+GlobalID("1")+`\") @cached { body } }"}`)
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, "unknown directive") {
		t.Fatalf("unknown directive: %s", out)
	}
	// Directive on a nested fragment spread.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { node(id: \"`+GlobalID("1")+`\") { ...F @skip(if: true) id } } fragment F on Document { body }"}`)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("skipped fragment spread leaked: %s", out)
	}
}

func TestBatchAmplificationCapAtomic(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// First element would delete; total root fields
	// across the batch exceed the cap, so the whole
	// batch is refused before anything executes.
	elem := `{"query":` + jsonString(aliasQuery(12, "node", `id: "`+GlobalID("2")+`"`, "id")) + `}`
	batch := `[{"query":"mutation { deleteDocument(id: \"` + GlobalID("1") + `\") { deleted } }"},` +
		strings.Repeat(elem+",", 8) + elem + `]`
	code, out := postLab(t, ts, bobAuth, batch)
	if code != 400 || !strings.Contains(out, "batch too complex") {
		t.Fatalf("over-cap batch: code=%d %s", code, out)
	}
	if srv.Requests["deleteDocument"] != 0 {
		t.Fatal("batch cap refusal still executed first element")
	}
	_, out = postLab(t, ts, bobAuth, searchBody("private"))
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatal("alice document deleted by refused batch")
	}
	// Exactly at the cap executes: 10 elements x 10
	// aliased root fields.
	elem10 := `{"query":` + jsonString(aliasQuery(10, "node", `id: "`+GlobalID("2")+`"`, "body")) + `}`
	batch = "[" + strings.Repeat(elem10+",", 9) + elem10 + "]"
	code, out = postLab(t, ts, bobAuth, batch)
	if code != 200 || strings.Count(out, srv.BobMarker) != MaxBatchRootFields {
		t.Fatalf("at-cap batch: code=%d markers=%d", code, strings.Count(out, srv.BobMarker))
	}
	// Per-element operationName selection in a batch.
	batch = `[{"query":"query A { __typename } query B { searchDocuments(query: \"%\") { body } }","operationName":"B"},` +
		`{"query":"query A { __typename } query B { searchDocuments(query: \"%\") { body } }","operationName":"A"}]`
	_, out = postLab(t, ts, bobAuth, batch)
	if strings.Count(out, srv.AliceMarker) != 1 || !strings.Contains(out, `"__typename":"Query"`) {
		t.Fatalf("batch operationName: %s", out)
	}
}

func TestIntrospectionVariants(t *testing.T) {
	srv, ts := labServer(t, Defended)
	// __schema types + directives with locations.
	_, out := postLab(t, ts, bobAuth,
		`{"query":"query { __schema { types { name kind } directives { name locations } } }"}`)
	for _, want := range []string{`"name":"Document"`, `"name":"searchDocuments"`,
		`"name":"skip"`, "FRAGMENT_SPREAD", `"kind":"INTERFACE"`, `"name":"UpdateDocumentInput"`} {
		// searchDocuments appears via types? No: field
		// names are under queryType, checked below.
		if want == `"name":"searchDocuments"` {
			continue
		}
		if !strings.Contains(out, want) {
			t.Fatalf("__schema missing %s: %s", want, out)
		}
	}
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatal("introspection leaked marker")
	}
	// Field args + return types walkable.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { __type(name: \"Mutation\") { name kind fields { name type { name kind } args { name } } } }"}`)
	for _, want := range []string{"deleteDocument", "updateDocument", `"name":"input"`, `"name":"DeletePayload"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("__type Mutation missing %s: %s", want, out)
		}
	}
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { __schema { queryType { fields { name args { name } } } } }"}`)
	if !strings.Contains(out, "searchDocuments") || !strings.Contains(out, `"name":"query"`) {
		t.Fatalf("queryType fields/args: %s", out)
	}
	// Scalar and unknown types: fields null / type null.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { __type(name: \"String\") { name kind fields { name } } }"}`)
	if !strings.Contains(out, `"fields":null`) {
		t.Fatalf("scalar __type: %s", out)
	}
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { __type(name: \"Nope\") { name } }"}`)
	if !strings.Contains(out, `"__type":null`) {
		t.Fatalf("unknown __type: %s", out)
	}
	// Aliased introspection + fragment on __Schema
	// (the type name discovery tooling writes).
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { s: __schema { ...S } } fragment S on __Schema { queryType { name } }"}`)
	if !strings.Contains(out, `"s":{"queryType":{"name":"Query"}}`) {
		t.Fatalf("aliased/fragment introspection: %s", out)
	}
	// Selection filtering: asking only for the type
	// name must not dump field names.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { __schema { queryType { name } } }"}`)
	if strings.Contains(out, "deleteDocument") {
		t.Fatalf("introspection selection not honoured: %s", out)
	}
	// Introspection is query-only and authenticated.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"mutation { __schema { queryType { name } } }"}`)
	if strings.Contains(out, `"__schema":{`) {
		t.Fatalf("mutation introspection executed: %s", out)
	}
	_, out = postLab(t, ts, "",
		`{"query":"query { __schema { queryType { fields { name } } } }"}`)
	if strings.Contains(out, "deleteDocument") || !strings.Contains(out, "UNAUTHENTICATED") {
		t.Fatalf("unauthenticated introspection: %s", out)
	}
	// __type without a name is a validation refusal,
	// not a null type.
	_, out = postLab(t, ts, bobAuth, `{"query":"query { __type { name } }"}`)
	if !strings.Contains(out, "name argument required") {
		t.Fatalf("__type no name: %s", out)
	}
	// @skip introspection does not execute/count.
	before := srv.Requests["__schema"]
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { __schema @skip(if: true) { queryType { name } } }"}`)
	if strings.Contains(out, "__schema") || srv.Requests["__schema"] != before {
		t.Fatalf("skipped introspection: %s", out)
	}
}

func TestVerboseFieldSuggestions(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// Root typo suggests the real field, leaks no data.
	_, out := postLab(t, ts, bobAuth,
		`{"query":"query { documnt(id: \"`+GlobalID("1")+`\") { body } }"}`)
	if !strings.Contains(out, "did you mean document?") || strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("root suggestion: %s", out)
	}
	// Mutation typo: suggested, and the delete beside
	// it does not execute (whole-document refusal).
	_, out = postLab(t, ts, bobAuth,
		`{"query":"mutation { deleteDocument(id: \"`+GlobalID("1")+`\") { deleted } deletDocument(id: \"`+GlobalID("1")+`\") { deleted } }"}`)
	if !strings.Contains(out, "did you mean deleteDocument?") || srv.Requests["deleteDocument"] != 0 {
		t.Fatalf("mutation suggestion/sibling: %s", out)
	}
	// Nested typo suggests within the selection type.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { node(id: \"`+GlobalID("1")+`\") { bod } }"}`)
	if !strings.Contains(out, "did you mean body?") || strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("nested suggestion: %s", out)
	}
	// Far-off names get no suggestion; very long names
	// are truncated in the echo, never reflected whole.
	_, out = postLab(t, ts, bobAuth, `{"query":"query { zzzzzz { id } }"}`)
	if strings.Contains(out, "did you mean") {
		t.Fatalf("spurious suggestion: %s", out)
	}
	long := strings.Repeat("x", 500)
	_, out = postLab(t, ts, bobAuth, `{"query":"query { `+long+` { id } }"}`)
	if strings.Contains(out, long) || len(out) > 300 {
		t.Fatalf("long unknown field reflected: len=%d", len(out))
	}
	// Document intact after all refusals.
	_, out = postLab(t, ts, bobAuth, searchBody("private"))
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatal("alice document harmed by suggestion refusals")
	}
}

func TestSuggestFieldUnit(t *testing.T) {
	known := map[string]bool{"document": true, "node": true, "nodes": true}
	for unknown, want := range map[string]string{
		"documnt": "document", "nod": "node", "nodesx": "nodes",
		"zzzzzz": "", strings.Repeat("d", 100): "",
	} {
		if got := suggestField(unknown, known); got != want {
			t.Errorf("suggestField(%q)=%q want %q", unknown, got, want)
		}
	}
}

func TestProofPathNamesPinned(t *testing.T) {
	rep, _ := runMode(t, Defended)
	want := []string{"document", "node", "viewer.documents", "nodes",
		"alias.node", "batch.node", "document.fragment", "document.literal",
		"documents.connection", "alias.document", "node.directive",
		"batch.alias.node", "search.documents", "search.wildcard"}
	if len(rep.Paths) != len(want) {
		t.Fatalf("paths=%d want %d", len(rep.Paths), len(want))
	}
	for i, name := range want {
		if rep.Paths[i].Path != name {
			t.Errorf("path[%d]=%s want %s", i, rep.Paths[i].Path, name)
		}
	}
}
