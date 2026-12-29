package gqllab

// Adversarial review 2026-12-29 (lane Q3):
//   - Root field merging across directives (2026-12-28
//     second pass) unioned the occurrences' selections
//     without re-validating the union, so conflicting
//     sub-selections (x:id in one occurrence, x:body in
//     the other) executed last-wins instead of refusing
//     as a duplicate response key like every other
//     merging shape.
//   - Introspection declared the lab's list fields
//     (nodes, searchDocuments, viewer.documents) as
//     returning the bare object type, so discovery
//     tooling walking type kinds was told a list is a
//     single object.
// Failing-first, with positive controls that legitimate
// merged unions and scalar/object type shapes hold.

import (
	"strings"
	"testing"
)

func TestReview20261229CoalescedRootConflictRefused(t *testing.T) {
	srv, ts := labServer(t, Defended)
	// Conflicting alias inside merged root occurrences.
	body := labPost20261225(t, ts.URL,
		`query { a: document(id: "2") { x: id } a: document(id: "2") @include(if: true) { x: body } }`, nil)
	if !strings.Contains(body, "duplicate response key") {
		t.Errorf("coalesced conflict not refused: %s", body)
	}
	if strings.Contains(body, srv.BobMarker) {
		t.Errorf("coalesced conflict leaked body last-wins: %s", body)
	}
	// Deeper conflict through a merged object field.
	body = labPost20261225(t, ts.URL,
		`query { a: viewer { documents { x: id } } a: viewer @include(if: true) { documents { x: body } } }`, nil)
	if !strings.Contains(body, "duplicate response key") {
		t.Errorf("deep coalesced conflict not refused: %s", body)
	}
	// Positive control: non-conflicting union still merges.
	body = labPost20261225(t, ts.URL,
		`query { a: document(id: "2") { id } a: document(id: "2") @include(if: true) { owner } }`, nil)
	if strings.Contains(body, "duplicate") || !strings.Contains(body, `"owner":"bob"`) {
		t.Errorf("legitimate merged union broke: %s", body)
	}
}

func TestReview20261229IntrospectionListTypes(t *testing.T) {
	_, ts := labServer(t, Defended)
	body := labPost20261225(t, ts.URL,
		`query { __type(name: "Query") { fields { name type { kind name ofType { kind name } } } } }`, nil)
	// nodes and searchDocuments return lists of Document.
	for _, field := range []string{"nodes", "searchDocuments"} {
		i := strings.Index(body, `"name":"`+field+`"`)
		if i < 0 {
			t.Fatalf("field %s missing: %s", field, body)
		}
		window := body[i:]
		if j := strings.Index(window, `"name":"`); j > 0 {
			// keep whole tail; kind check below is scoped
			_ = j
		}
		if !strings.Contains(window[:minQ3(len(window), 220)], `"kind":"LIST"`) {
			t.Errorf("field %s not declared LIST: %s", field, window[:minQ3(len(window), 220)])
		}
	}
	// Positive control: document stays a bare object type.
	i := strings.Index(body, `"name":"document"`)
	if i < 0 || !strings.Contains(body[i:minQ3(len(body), i+220)], `"kind":"OBJECT"`) {
		t.Errorf("document type shape broke: %s", body)
	}
	body = labPost20261225(t, ts.URL,
		`query { __type(name: "Viewer") { fields { name type { kind ofType { name } } } } }`, nil)
	if !strings.Contains(body, `"kind":"LIST"`) || !strings.Contains(body, `"name":"Document"`) {
		t.Errorf("viewer.documents not declared [Document]: %s", body)
	}
}

func minQ3(a, b int) int {
	if a < b {
		return a
	}
	return b
}
