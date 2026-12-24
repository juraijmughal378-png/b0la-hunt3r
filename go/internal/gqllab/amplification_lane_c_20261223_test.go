package gqllab

// Lane C (2026-12-23): amplification budgets that reset
// per unit. The introspection payload budget reset per
// field and per batch element (21 aliased __schema
// walks, or a 10-element batch of them, each expanded
// to the full cap); nodes(ids:) was capped per call
// only (a batch of aliased nodes roots returned 5,000
// documents); root-spread expansion and Boolean-variable
// validation budgets reset per operation (thousands of
// unselected operations each re-expanded/re-walked the
// same fragment). Budgets now bound the operation and
// the batch/document as a whole, refused atomically
// before any sibling mutation executes. A root fragment
// wrapping nested inline fragments was also refused
// although it is ordinary GraphQL.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// deepIntroSelection is a types->fields->type walk:
// depth 4 answers alone (~41 KiB), depth 5 exceeds
// the payload budget alone.
func deepIntroSelection(depth int) string {
	inner := "name"
	for i := 0; i < depth; i++ {
		inner = "fields { type { " + inner + " } }"
	}
	return "__schema { types { " + inner + " } }"
}

func TestLaneCAliasedIntrospectionSharesBudget(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	one := `query { ` + deepIntroSelection(4) + ` }`
	body, _ := json.Marshal(map[string]any{"query": one})
	_, out := postLab(t, ts, bobAuth, string(body))
	if strings.Contains(out, "too complex") || len(out) < 10000 {
		t.Fatalf("single deep introspection must answer: %.200s", out)
	}
	// Plain + 20 aliases is at the alias cap, but the
	// payload budget is spent once for the operation:
	// refused whole, sibling read does not execute.
	var q strings.Builder
	q.WriteString(`query { node(id: "` + GlobalID("2") + `") { body } `)
	q.WriteString(deepIntroSelection(4) + " ")
	for i := 0; i < 19; i++ {
		fmt.Fprintf(&q, "s%d: %s ", i, deepIntroSelection(4))
	}
	q.WriteString("}")
	body, _ = json.Marshal(map[string]any{"query": q.String()})
	before := srv.RequestCount("node")
	_, out = postLab(t, ts, bobAuth, string(body))
	if !strings.Contains(out, "too complex") ||
		strings.Contains(out, srv.BobMarker) ||
		srv.RequestCount("node") != before {
		t.Fatalf("aliased introspection amplification not refused: %.200s", out)
	}
	// Two shallower walks share the budget and
	// still answer.
	q.Reset()
	q.WriteString("query { " + deepIntroSelection(3) + " s0: " + deepIntroSelection(3) + " }")
	body, _ = json.Marshal(map[string]any{"query": q.String()})
	_, out = postLab(t, ts, bobAuth, string(body))
	if strings.Contains(out, "too complex") || strings.Count(out, `"__schema"`) != 1 ||
		!strings.Contains(out, `"s0":`) {
		t.Fatalf("two introspection walks must answer: %.200s", out)
	}
	// Directive-skipped walks spend nothing: the live
	// walk beside 19 skipped ones answers.
	q.Reset()
	q.WriteString("query { " + deepIntroSelection(4) + " ")
	for i := 0; i < 19; i++ {
		fmt.Fprintf(&q, "s%d: __schema @skip(if: true) { types { name } } ", i)
	}
	q.WriteString("}")
	body, _ = json.Marshal(map[string]any{"query": q.String()})
	_, out = postLab(t, ts, bobAuth, string(body))
	if strings.Contains(out, "too complex") || strings.Contains(out, `"s0":`) {
		t.Fatalf("skipped introspection must not spend budget: %.200s", out)
	}
}

func TestLaneCBatchIntrospectionAtomic(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	elem := `{"query":` + jsonString(`query { `+deepIntroSelection(4)+` }`) + `}`
	// Delete first, then 9 deep-introspection elements:
	// root/alias/directive totals are tiny, but the
	// batch introspection total is ~9x the budget.
	// Refused atomically before the delete executes.
	batch := `[{"query":"mutation { deleteDocument(id: \"` + GlobalID("1") +
		`\") { deleted } }"},` + strings.Repeat(elem+",", 8) + elem + `]`
	code, out := postLab(t, ts, bobAuth, batch)
	if code != 400 || !strings.Contains(out, "batch too complex") {
		t.Fatalf("batch introspection amplification: code=%d %.200s", code, out)
	}
	if srv.RequestCount("deleteDocument") != 0 {
		t.Fatal("refused batch executed the delete")
	}
	_, out = postLab(t, ts, bobAuth, searchBody("private"))
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatal("alice document deleted by refused batch")
	}
	// Two shallower walks in one batch share the
	// budget and answer.
	shallow := `{"query":` + jsonString(`query { `+deepIntroSelection(3)+` }`) + `}`
	code, out = postLab(t, ts, bobAuth, "["+shallow+","+shallow+"]")
	if code != 200 || strings.Count(out, `"__schema"`) != 2 {
		t.Fatalf("two-element introspection batch: code=%d %.200s", code, out)
	}
	// One over-budget element refuses the batch whole
	// rather than letting an earlier delete land.
	deep := `{"query":` + jsonString(`query { `+deepIntroSelection(5)+` }`) + `}`
	batch = `[{"query":"mutation { deleteDocument(id: \"` + GlobalID("1") +
		`\") { deleted } }"},` + deep + `]`
	code, out = postLab(t, ts, bobAuth, batch)
	if code != 400 || srv.RequestCount("deleteDocument") != 0 {
		t.Fatalf("over-budget batch element: code=%d %.200s", code, out)
	}
}

func nodesIDsArg(n int) string {
	return "[" + strings.Repeat(`"2",`, n-1) + `"2"]`
}

func TestLaneCNodesIDsTotalPerOperation(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// Each call is at the per-call cap (50); three
	// aliased calls total 150 > per-operation cap.
	q := `query { a: nodes(ids: ` + nodesIDsArg(MaxNodesIDs) + `) { body } ` +
		`b: nodes(ids: ` + nodesIDsArg(MaxNodesIDs) + `) { body } ` +
		`c: nodes(ids: ` + nodesIDsArg(MaxNodesIDs) + `) { body } }`
	_, out := postLab(t, ts, bobAuth, `{"query":`+jsonString(q)+`}`)
	if !strings.Contains(out, "too many ids") || strings.Contains(out, srv.BobMarker) ||
		srv.RequestCount("nodes") != 0 {
		t.Fatalf("per-operation bulk amplification not refused: %.200s", out)
	}
	// Exactly at the per-operation cap executes.
	q = `query { a: nodes(ids: ` + nodesIDsArg(MaxNodesIDs) + `) { body } ` +
		`b: nodes(ids: ` + nodesIDsArg(MaxNodesIDs) + `) { body } }`
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(q)+`}`)
	if strings.Count(out, srv.BobMarker) != MaxNodesIDsPerOperation {
		t.Fatalf("at-cap bulk total must execute: %.200s", out)
	}
	// A directive-skipped call fetches nothing and
	// spends no bulk budget.
	q = `query { a: nodes(ids: ` + nodesIDsArg(MaxNodesIDs) + `) { body } ` +
		`b: nodes(ids: ` + nodesIDsArg(MaxNodesIDs) + `) { body } ` +
		`c: nodes(ids: ` + nodesIDsArg(MaxNodesIDs) + `) @skip(if: true) { body } }`
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(q)+`}`)
	if strings.Count(out, srv.BobMarker) != MaxNodesIDsPerOperation ||
		strings.Contains(out, `"c":`) {
		t.Fatalf("skipped bulk call must not spend budget: %.200s", out)
	}
}

func TestLaneCBatchNodesIDsAtomic(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	elem := `{"query":` + jsonString(`query { nodes(ids: `+nodesIDsArg(MaxNodesIDs)+`) { body } }`) + `}`
	// Delete first, then three bulk elements: batch
	// bulk total 150 > cap, refused before the delete.
	batch := `[{"query":"mutation { deleteDocument(id: \"` + GlobalID("1") +
		`\") { deleted } }"},` + elem + `,` + elem + `,` + elem + `]`
	code, out := postLab(t, ts, bobAuth, batch)
	if code != 400 || !strings.Contains(out, "batch too complex") ||
		srv.RequestCount("deleteDocument") != 0 || srv.RequestCount("nodes") != 0 {
		t.Fatalf("batch bulk amplification: code=%d %.200s", code, out)
	}
	_, out = postLab(t, ts, bobAuth, searchBody("private"))
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatal("alice document deleted by refused batch")
	}
	// Batch bulk total exactly at the cap executes.
	code, out = postLab(t, ts, bobAuth, "["+elem+","+elem+"]")
	if code != 200 || strings.Count(out, srv.BobMarker) != MaxBatchNodesIDs {
		t.Fatalf("at-cap batch bulk: code=%d markers=%d", code, strings.Count(out, srv.BobMarker))
	}
	// Bulk ids supplied by variable count too.
	varElem := `{"query":"query($ids: [ID!]!) { nodes(ids: $ids) { body } }","variables":{"ids":[` +
		strings.Repeat(`"2",`, MaxNodesIDs-1) + `"2"]}}`
	code, out = postLab(t, ts, bobAuth, "["+varElem+","+varElem+","+varElem+"]")
	if code != 400 || !strings.Contains(out, "batch too complex") {
		t.Fatalf("variable bulk batch amplification: code=%d %.200s", code, out)
	}
}

func TestLaneCMultiOperationExpansionBudgetShared(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	frag := "fragment Q on Query { "
	for i := 0; i < 20; i++ {
		frag += fmt.Sprintf("a%d: node(id: %q) { body } ", i, GlobalID("2"))
	}
	frag += "}"
	// 2,000 unselected operations each re-expand the
	// same 20-field root fragment: the selected
	// operation is ordinary, the document is not.
	var doc strings.Builder
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&doc, "query A%d { ...Q } ", i)
	}
	doc.WriteString(frag)
	if doc.Len() > 64<<10 {
		t.Fatalf("fixture exceeds body cap: %d", doc.Len())
	}
	body, _ := json.Marshal(map[string]any{"query": doc.String(), "operationName": "A0"})
	_, out := postLab(t, ts, bobAuth, string(body))
	if strings.Contains(out, srv.BobMarker) || srv.RequestCount("node") != 0 {
		t.Fatalf("multi-operation expansion amplification executed: %.200s", out)
	}
	// A handful of operations sharing the fragment
	// still executes the selected one.
	doc.Reset()
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&doc, "query A%d { ...Q } ", i)
	}
	doc.WriteString(frag)
	body, _ = json.Marshal(map[string]any{"query": doc.String(), "operationName": "A0"})
	_, out = postLab(t, ts, bobAuth, string(body))
	if strings.Count(out, srv.BobMarker) != 20 {
		t.Fatalf("moderate multi-operation document must execute: %.200s", out)
	}
}

func TestLaneCBooleanWalkBudgetSharedFailClosed(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// Fragment with 20 aliased fields; 300 unselected
	// operations spread it inside node. Each walk is
	// ~21 selection nodes, the document walk is
	// ~6,300 — past the shared budget.
	frag := "fragment F on Document { "
	for i := 0; i < 20; i++ {
		frag += fmt.Sprintf("a%d: body ", i)
	}
	frag += "}"
	var doc strings.Builder
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&doc, "query A%d { node(id: %q) { ...F } } ", i, GlobalID("2"))
	}
	doc.WriteString("query Z { __typename } " + frag)
	body, _ := json.Marshal(map[string]any{"query": doc.String(), "operationName": "Z"})
	_, out := postLab(t, ts, bobAuth, string(body))
	if strings.Contains(out, `"__typename":"Query"`) {
		t.Fatalf("document-wide boolean walk amplification executed: %.200s", out)
	}
	// Fail closed: an ill-typed directive variable in
	// the selected operation after budget exhaustion
	// still refuses, never executes the read.
	doc.Reset()
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&doc, "query A%d { node(id: %q) { ...F } } ", i, GlobalID("2"))
	}
	doc.WriteString(`query Z($show: String!) { node(id: "` + GlobalID("1") +
		`") { body @skip(if: $show) } } ` + frag)
	body, _ = json.Marshal(map[string]any{
		"query": doc.String(), "operationName": "Z",
		"variables": map[string]any{"show": true},
	})
	_, out = postLab(t, ts, bobAuth, string(body))
	if strings.Contains(out, srv.AliceMarker) || srv.RequestCount("node") != 0 {
		t.Fatalf("ill-typed directive after budget exhaustion executed: %.200s", out)
	}
	// Moderate sharing still executes.
	doc.Reset()
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&doc, "query A%d { node(id: %q) { ...F } } ", i, GlobalID("2"))
	}
	doc.WriteString("query Z { __typename } " + frag)
	body, _ = json.Marshal(map[string]any{"query": doc.String(), "operationName": "Z"})
	_, out = postLab(t, ts, bobAuth, string(body))
	if !strings.Contains(out, `"__typename":"Query"`) {
		t.Fatalf("moderate boolean walk must execute: %.200s", out)
	}
}

func TestLaneCRootFragmentNestedInline(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	id := GlobalID("1")
	// Nested inline fragments inside a root fragment
	// execute like the same shape written at the root.
	_, out := postLab(t, ts, bobAuth,
		`{"query":"query { ...Q } fragment Q on Query { ... { ... on Query { node(id: \"`+id+`\") { body } } } }"}`)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("nested inline in root fragment refused: %.200s", out)
	}
	// A spread inside a nested inline resolves too.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { ...Q } fragment Q on Query { ... { ...R } } fragment R on Query { node(id: \"`+id+`\") { body } }"}`)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("spread in nested inline refused: %.200s", out)
	}
	// Directives propagate through every level.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { __typename ...Q } fragment Q on Query { ... @skip(if: true) { ... { node(id: \"`+id+`\") { body } } } }"}`)
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, `"__typename":"Query"`) {
		t.Fatalf("nested inline directive not honoured: %.200s", out)
	}
	// A mismatched inline type at any depth refuses.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { ...Q } fragment Q on Query { ... { ... on Mutation { node(id: \"`+id+`\") { body } } } }"}`)
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, `"errors"`) {
		t.Fatalf("nested inline type mismatch executed: %.200s", out)
	}
}
