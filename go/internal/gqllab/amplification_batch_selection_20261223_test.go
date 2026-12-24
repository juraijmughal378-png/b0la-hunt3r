package gqllab

// Adversarial review (2026-12-23, after lane C): the
// selection-node validation budget still reset per
// batch element. Lane C shared the introspection and
// bulk-ids budgets across the batch, but a fragment
// diamond branching through different selection sets
// (fields/interfaces/possibleTypes, so no duplicate
// response keys) expands ~4,894 validation nodes from
// a 633-byte document — under the 5,000 per-operation
// cap, so one element executes — and a 10-element
// batch executed ~48,940 validation nodes while the
// root/alias/directive/bulk/introspection batch totals
// stayed at ~10/0/0/0/0. Selection nodes are now capped
// across the batch like introspection nodes, refused
// atomically before any element executes.

import (
	"fmt"
	"strings"
	"testing"
)

// branchingFragmentDoc is __typename plus unused
// __Type fragments F0..Fdepth, each spreading the next
// through three different selection sets. Validation
// walks every definition expanded: depth 5 expands
// 1,617 nodes, depth 6 expands 4,894 (both execute
// alone), depth 7 expands 14,732 (refused alone).
func branchingFragmentDoc(depth int) string {
	var b strings.Builder
	b.WriteString("query { __typename } ")
	for i := 0; i < depth; i++ {
		fmt.Fprintf(&b, "fragment F%d on __Type { fields { type { ...F%d } } interfaces { ...F%d } possibleTypes { ...F%d } } ",
			i, i+1, i+1, i+1)
	}
	fmt.Fprintf(&b, "fragment F%d on __Type { name }", depth)
	return b.String()
}

func TestBatchSelectionBudgetShared(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	deep := branchingFragmentDoc(6)
	// One element alone is under the per-operation
	// selection budget and executes, singly and as a
	// one-element batch.
	_, out := postLab(t, ts, bobAuth, `{"query":`+jsonString(deep)+`}`)
	if !strings.Contains(out, `"__typename":"Query"`) {
		t.Fatalf("single deep-selection element must execute: %.200s", out)
	}
	elem := `{"query":` + jsonString(deep) + `}`
	code, out := postLab(t, ts, bobAuth, "["+elem+"]")
	if code != 200 || !strings.Contains(out, `"__typename":"Query"`) {
		t.Fatalf("one-element deep-selection batch must execute: code=%d %.200s", code, out)
	}
	// Ten such elements share one batch selection
	// budget: refused whole, nothing executes.
	batch := "[" + strings.Repeat(elem+",", 9) + elem + "]"
	code, out = postLab(t, ts, bobAuth, batch)
	if code != 400 || !strings.Contains(out, "batch too complex") ||
		strings.Contains(out, `"__typename"`) {
		t.Fatalf("batch selection amplification not refused: code=%d %.200s", code, out)
	}
	// A delete in element one must not land before the
	// over-budget selection work behind it is seen.
	batch = `[{"query":"mutation { deleteDocument(id: \"` + GlobalID("1") +
		`\") { deleted } }"},` + elem + `,` + elem + `]`
	code, out = postLab(t, ts, bobAuth, batch)
	if code != 400 || !strings.Contains(out, "batch too complex") ||
		srv.RequestCount("deleteDocument") != 0 {
		t.Fatalf("batch selection amplification not atomic: code=%d %.200s", code, out)
	}
	_, out = postLab(t, ts, bobAuth, searchBody("private"))
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatal("alice document deleted by refused batch")
	}
	// Moderate sharing still executes: two depth-5
	// elements expand 3,234 nodes in total.
	shallow := `{"query":` + jsonString(branchingFragmentDoc(5)) + `}`
	code, out = postLab(t, ts, bobAuth, "["+shallow+","+shallow+"]")
	if code != 200 || strings.Count(out, `"__typename":"Query"`) != 2 {
		t.Fatalf("moderate batch selection sharing must execute: code=%d %.200s", code, out)
	}
	// Four depth-5 elements (6,468 nodes) cross the
	// shared budget even though each is far under the
	// per-operation cap alone.
	batch = "[" + strings.Repeat(shallow+",", 3) + shallow + "]"
	code, out = postLab(t, ts, bobAuth, batch)
	if code != 400 || !strings.Contains(out, "batch too complex") {
		t.Fatalf("four-element selection sharing not refused: code=%d %.200s", code, out)
	}
}
