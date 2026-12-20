package gqllab

// 2026-12-20 second re-review: selection fallback,
// mutation atomicity, nested validation, undefined
// variables, update body omission, envelope dup keys.

import (
	"strings"
	"testing"
)

func TestReview2SelectionFallbackClosed(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	for name, body := range map[string]string{
		"no selection":            `{"query":"query { node(id: \"` + GlobalID("1") + `\") }"}`,
		"empty selection":         `{"query":"query { node(id: \"` + GlobalID("1") + `\") {} }"}`,
		"viewer no docs":          `{"query":"query { viewer { __typename } }"}`,
		"viewer spread":           `{"query":"query { viewer { ...V } } fragment V on Viewer { documents { id } }"}`,
		"connection pageinfo":     `{"query":"query { documentsConnection(first: 10) { pageInfo { hasNextPage } } }"}`,
		"connection edges cursor": `{"query":"query { documentsConnection(first: 10) { edges { cursor } } }"}`,
		"documents skipped":       `{"query":"query { viewer { documents @skip(if: true) { body } } }"}`,
		"wrong type fragment":     `{"query":"query { node(id: \"` + GlobalID("1") + `\") { ... on User { body } } }"}`,
		"wrong type spread":       `{"query":"query { node(id: \"` + GlobalID("1") + `\") { ...F } } fragment F on User { body }"}`,
		"nested bad directive":    `{"query":"query { node(id: \"` + GlobalID("1") + `\") { body @skip(if: \"yes\") } }"}`,
		"unknown nested field":    `{"query":"query { node(id: \"` + GlobalID("1") + `\") { bogus } }"}`,
		"scalar subselection":     `{"query":"query { node(id: \"` + GlobalID("1") + `\") { body { x } } }"}`,
	} {
		_, out := postLab(t, ts, bobAuth, body)
		if strings.Contains(out, srv.AliceMarker) {
			t.Errorf("%s leaked marker: %s", name, out)
		}
	}
}

func TestReview2MutationAtomicity(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	for name, q := range map[string]string{
		"invalid sibling update": `mutation { deleteDocument(id: "` + GlobalID("1") + `") { deleted } updateDocument(input: {}) { id } }`,
		"sibling missing id":     `mutation { deleteDocument(id: "` + GlobalID("1") + `") { deleted } x: deleteDocument { deleted } }`,
		"unknown spread":         `mutation { deleteDocument(id: "` + GlobalID("1") + `") { ...Nope } }`,
	} {
		body := `{"query":` + jsonString(q) + `}`
		_, out := postLab(t, ts, bobAuth, body)
		if strings.Contains(out, `"deleted":true`) {
			t.Errorf("%s executed delete: %s", name, out)
		}
	}
	if srv.Requests["deleteDocument"] != 0 {
		t.Fatal("validation-refused delete executed")
	}
	// Duplicate envelope keys: second query must not run.
	body := `{"query":"query { __typename }","query":"mutation { deleteDocument(id: \"` + GlobalID("1") + `\") { deleted } }"}`
	_, out := postLab(t, ts, bobAuth, body)
	if strings.Contains(out, `"deleted":true`) || srv.Requests["deleteDocument"] != 0 {
		t.Fatalf("duplicate envelope key executed: %s", out)
	}
}

func TestReview2UndefinedAndDuplicateVariables(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	body := `{"query":"query { node(id: $id) { body } }","variables":{"id":"` + GlobalID("1") + `"}}`
	_, out := postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("undefined variable executed: %s", out)
	}
	body = `{"query":"query($id: ID!, $id: ID = \"` + GlobalID("1") + `\") { node(id: $id) { body } }"}`
	_, out = postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("duplicate variable definition executed: %s", out)
	}
}

func TestReview2UpdateBodyAndEnum(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// Body omission refused, marker intact.
	body := `{"query":"mutation($input: UpdateDocumentInput!) { updateDocument(input: $input) { body } }","variables":{"input":{"id":"` +
		GlobalID("1") + `","ownerId":"bob"}}}`
	_, out := postLab(t, ts, bobAuth, body)
	if !strings.Contains(out, "body is required") {
		t.Fatalf("body omission shape: %s", out)
	}
	// Enum ownerId does not coerce to string.
	q := `mutation { updateDocument(input: {id: "` + GlobalID("1") + `", ownerId: bob, body: "pwned"}) { body } }`
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(q)+`}`)
	if strings.Contains(out, "pwned") {
		t.Fatalf("enum ownerId executed: %s", out)
	}
	_ = srv
}

func TestReview2RootFragmentSpread(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	q := `query { ...Q } fragment Q on Query { node(id: "` + GlobalID("1") + `") { body } }`
	_, out := postLab(t, ts, bobAuth, `{"query":`+jsonString(q)+`}`)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("root spread should execute like a real server: %s", out)
	}
	// Wrong-type root fragment refused.
	q = `query { ...Q } fragment Q on Mutation { deleteDocument(id: "` + GlobalID("1") + `") { deleted } }`
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(q)+`}`)
	if strings.Contains(out, `"deleted":true`) {
		t.Fatalf("mutation fragment in query executed: %s", out)
	}
	// Inline fragment without type condition.
	q = `query { ... { node(id: "` + GlobalID("1") + `") { body } } }`
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(q)+`}`)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("inline no-type should execute: %s", out)
	}
	// Nested inline without type.
	q = `query { node(id: "` + GlobalID("1") + `") { ... { body } } }`
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(q)+`}`)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("nested inline no-type should execute: %s", out)
	}
}

func TestReview2UnicodeEscapeAndBOM(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// \u0031 is "1": node(id: "Document:\u0031") style
	// global ID with escaped digit must resolve.
	escaped := "query { node(id: \"\\u0052G9jdW1lbnQ6MQ==\") { body } }"
	_, out := postLab(t, ts, bobAuth, `{"query":`+jsonString(escaped)+`}`)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("unicode escape id: %s", out)
	}
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString("\ufeffquery { __typename }")+`}`)
	if !strings.Contains(out, "__typename") {
		t.Fatalf("BOM document: %s", out)
	}
	bad := `query { node(id: "a\q") { body } }`
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(bad)+`}`)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("invalid escape executed: %s", out)
	}
}
