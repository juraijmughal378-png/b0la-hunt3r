package gqllab

// 2026-12-22 wave9B: batch/alias amplification.
// The per-operation alias/directive caps counted a
// fragment definition once, however many parents spread
// it, and the batch cap counted root fields only — so
// fragment reuse multiplied rendered aliases/directives
// past the caps, and a batch of nested-alias elements
// multiplied them again while its root-field total
// stayed tiny. Caps must bound executed work: expanded
// fragment spreads per operation, and alias/directive
// totals across the whole batch, refused atomically
// before any element (mutation included) executes.

import (
	"fmt"
	"strings"
	"testing"
)

func aliasedBodyFragment(n int) string {
	var b strings.Builder
	b.WriteString("fragment F on Document { ")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "a%d: body ", i)
	}
	b.WriteString("}")
	return b.String()
}

func TestWave9BFragmentSpreadAliasAmplification(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// 10 aliased parents each spread a 10-alias
	// fragment: written count is 20 (at cap), executed
	// aliases are 10 + 10*10 = 110.
	var q strings.Builder
	q.WriteString("query { ")
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&q, "p%d: node(id: %q) { ...F } ", i, GlobalID("2"))
	}
	q.WriteString("} " + aliasedBodyFragment(10))
	_, out := postLab(t, ts, bobAuth, `{"query":`+jsonString(q.String())+`}`)
	if strings.Contains(out, srv.BobMarker) || !strings.Contains(out, "too many aliases") {
		t.Fatalf("fragment-spread alias amplification not refused: %.200s", out)
	}
	if srv.Requests["node"] != 0 {
		t.Fatalf("refused operation executed node %d times", srv.Requests["node"])
	}
	// Fragment reuse within the expanded cap still
	// executes: 2 parents + 2*9 nested = 20, at cap.
	q.Reset()
	q.WriteString("query { ")
	for i := 0; i < 2; i++ {
		fmt.Fprintf(&q, "p%d: node(id: %q) { ...F } ", i, GlobalID("2"))
	}
	q.WriteString("} " + aliasedBodyFragment(9))
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(q.String())+`}`)
	if strings.Count(out, srv.BobMarker) != 18 {
		t.Fatalf("at-cap fragment reuse must execute: %.200s", out)
	}
	// An unused fragment still counts once as written:
	// it must not ride along unexamined.
	q.Reset()
	q.WriteString("query { __typename } " + aliasedBodyFragment(MaxAliasesPerOperation+1))
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(q.String())+`}`)
	if strings.Contains(out, `"__typename":"Query"`) ||
		!strings.Contains(out, "too many aliases") {
		t.Fatalf("unused over-cap fragment not refused: %.200s", out)
	}
	// Same for an unused root fragment, which the old
	// counter skipped entirely.
	var root strings.Builder
	root.WriteString("query { __typename } fragment Q on Query { ")
	for i := 0; i < MaxAliasesPerOperation+1; i++ {
		fmt.Fprintf(&root, "a%d: node(id: %q) { body } ", i, GlobalID("1"))
	}
	root.WriteString("}")
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(root.String())+`}`)
	if strings.Contains(out, `"__typename":"Query"`) ||
		strings.Contains(out, srv.AliceMarker) ||
		!strings.Contains(out, "too many aliases") {
		t.Fatalf("unused over-cap root fragment not refused: %.200s", out)
	}
	// A used root fragment is counted through its
	// expanded fields only, never double-counted
	// through its definition: 11 aliases execute.
	root.Reset()
	root.WriteString("query { ...Q } fragment Q on Query { ")
	for i := 0; i < 11; i++ {
		fmt.Fprintf(&root, "a%d: node(id: %q) { body } ", i, GlobalID("2"))
	}
	root.WriteString("}")
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(root.String())+`}`)
	if strings.Count(out, srv.BobMarker) != 11 {
		t.Fatalf("used root fragment double-counted: %.200s", out)
	}
}

func TestWave9BFragmentSpreadDirectiveAmplification(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	frag := "fragment F on Document { body" +
		strings.Repeat(" @include(if: true)", 10) + " }"
	mk := func(parents int) string {
		var q strings.Builder
		q.WriteString("query { ")
		for i := 0; i < parents; i++ {
			fmt.Fprintf(&q, "p%d: node(id: %q) { ...F } ", i, GlobalID("2"))
		}
		q.WriteString("} " + frag)
		return q.String()
	}
	// 10 parents x 10 directives in the fragment:
	// written once (10), executed 100 > cap 50.
	_, out := postLab(t, ts, bobAuth, `{"query":`+jsonString(mk(10))+`}`)
	if strings.Contains(out, srv.BobMarker) || !strings.Contains(out, "too many directives") {
		t.Fatalf("fragment-spread directive amplification not refused: %.200s", out)
	}
	if srv.Requests["node"] != 0 {
		t.Fatalf("refused operation executed node %d times", srv.Requests["node"])
	}
	// 5 parents x 10 = 50, at cap, executes.
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(mk(5))+`}`)
	if strings.Count(out, srv.BobMarker) != 5 {
		t.Fatalf("at-cap fragment directives must execute: %.200s", out)
	}
}

func TestWave9BBatchNestedAliasAmplificationAtomic(t *testing.T) {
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
	elem := `{"query":` + jsonString(nested(MaxAliasesPerOperation)) + `}`
	// Delete first, then 9 nested-alias elements:
	// root-field total is 10, per-element aliases are
	// at cap, but batch alias total is 180. The whole
	// batch must refuse before the delete executes.
	batch := `[{"query":"mutation { deleteDocument(id: \"` + GlobalID("1") +
		`\") { deleted } }"},` + strings.Repeat(elem+",", 8) + elem + `]`
	code, out := postLab(t, ts, bobAuth, batch)
	if code != 400 || !strings.Contains(out, "batch too complex") {
		t.Fatalf("batch nested-alias amplification: code=%d %.200s", code, out)
	}
	if srv.Requests["deleteDocument"] != 0 || srv.Requests["nodes"] != 0 {
		t.Fatalf("refused batch executed: %v", srv.Requests)
	}
	_, out = postLab(t, ts, bobAuth, searchBody("private"))
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatal("alice document deleted by refused batch")
	}
	// Batch alias total exactly at the batch cap
	// executes: 5 elements x 20 nested aliases.
	batch = "[" + strings.Repeat(elem+",", 4) + elem + "]"
	code, out = postLab(t, ts, bobAuth, batch)
	if code != 200 || strings.Count(out, srv.BobMarker) != MaxBatchAliases {
		t.Fatalf("at-cap batch aliases: code=%d markers=%d %.200s",
			code, strings.Count(out, srv.BobMarker), out)
	}
}

func TestWave9BBatchDirectiveAmplificationAtomic(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	elem := `{"query":"query { node(id: \"` + GlobalID("2") + `\")` +
		strings.Repeat(" @include(if: true)", MaxDirectivesPerOperation) +
		` { body } }"}`
	// Each element is at the per-operation directive
	// cap and the root total is 3, but the batch
	// directive total (150) exceeds the batch cap.
	batch := `[{"query":"mutation { deleteDocument(id: \"` + GlobalID("1") +
		`\") { deleted } }"},` + elem + `,` + elem + `,` + elem + `]`
	code, out := postLab(t, ts, bobAuth, batch)
	if code != 400 || !strings.Contains(out, "batch too complex") {
		t.Fatalf("batch directive amplification: code=%d %.200s", code, out)
	}
	if srv.Requests["deleteDocument"] != 0 || srv.Requests["node"] != 0 {
		t.Fatalf("refused batch executed: %v", srv.Requests)
	}
	// Batch directive total exactly at the batch cap
	// executes: 2 elements x 50 directives.
	batch = "[" + elem + "," + elem + "]"
	code, out = postLab(t, ts, bobAuth, batch)
	if code != 200 || strings.Count(out, srv.BobMarker) != 2 {
		t.Fatalf("at-cap batch directives: code=%d %.200s", code, out)
	}
}
