package gqllab

// 2026-12-20 fifth reviewer pass: directive slice
// aliasing, fragment-diamond complexity, batch
// duplicate keys, cross-fragment duplicate response
// keys, strict Bearer, update body-size atomicity,
// nested arguments.

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestReview3DirectiveAliasing(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	q := `query { ... @skip(if: false) @include(if: true) @skip(if: false) {
		a: node(id: "` + GlobalID("1") + `") @skip(if: true) { body }
		b: node(id: "` + GlobalID("2") + `") @skip(if: false) { id } } }`
	_, out := postLab(t, ts, bobAuth, `{"query":`+jsonString(q)+`}`)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("skipped field executed via directive aliasing: %s", out)
	}
}

func TestReview3BatchDuplicateKeys(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	body := `[{"query":"query { __typename }","query":"mutation { deleteDocument(id: \"` + GlobalID("1") + `\") { deleted } }"}]`
	_, out := postLab(t, ts, bobAuth, body)
	if strings.Contains(out, `"deleted":true`) || srv.Requests["deleteDocument"] != 0 {
		t.Fatalf("batch duplicate key executed: %s", out)
	}
	// Duplicate keys inside variables.
	body = `{"query":"query($id: ID!) { node(id: $id) { body } }","variables":{"id":"` +
		GlobalID("2") + `","id":"` + GlobalID("1") + `"}}`
	_, out = postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("variables duplicate key executed: %s", out)
	}
}

func TestReview3CrossFragmentDuplicateKey(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	q := `query { node(id: "` + GlobalID("1") + `") { x: body ...F } } fragment F on Document { x: title }`
	_, out := postLab(t, ts, bobAuth, `{"query":`+jsonString(q)+`}`)
	if !strings.Contains(out, "duplicate") {
		t.Fatalf("cross-fragment duplicate key not refused: %s", out)
	}
	_ = srv
}

func TestReview3FragmentDiamondBounded(t *testing.T) {
	_, ts := labServer(t, Vulnerable)
	var b strings.Builder
	b.WriteString(`query { node(id: "` + GlobalID("1") + `") { ...F0 } } `)
	for i := 0; i < 17; i++ {
		fmt.Fprintf(&b, "fragment F%d on Document { ...F%d ...F%d } ", i, i+1, i+1)
	}
	b.WriteString(`fragment F17 on Document { id }`)
	start := time.Now()
	_, out := postLab(t, ts, bobAuth, `{"query":`+jsonString(b.String())+`}`)
	if time.Since(start) > 2*time.Second {
		t.Fatalf("diamond took %v", time.Since(start))
	}
	if !strings.Contains(out, "too complex") && !strings.Contains(out, "duplicate") {
		t.Fatalf("diamond shape: %s", out)
	}
}

func TestReview3StrictBearerAndNestedArgs(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	_, out := postLab(t, ts, bobToken, `{"query":"query { viewer { documents { body } } }"}`)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("bare token authenticated: %s", out)
	}
	q := `query { node(id: "` + GlobalID("1") + `") { body(bogus: 1) } }`
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(q)+`}`)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("nested bogus argument executed: %s", out)
	}
}

func TestReview3UpdateBodySizeAtomicity(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	big := strings.Repeat("x", 5000)
	q := `mutation { d: deleteDocument(id: "` + GlobalID("3") + `") { deleted } u: updateDocument(input: {id: "` +
		GlobalID("2") + `", ownerId: "bob", body: "` + big + `"}) { id } }`
	_, out := postLab(t, ts, bobAuth, `{"query":`+jsonString(q)+`}`)
	if strings.Contains(out, `"deleted":true`) || srv.Requests["deleteDocument"] != 0 {
		t.Fatalf("delete executed despite sibling body-size error: %s", out)
	}
}
