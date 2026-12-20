package gqllab

// 2026-12-20 independent review findings, pinned:
// variable fallback routing to delete, operation-type
// confusion, unknown sibling executing a delete,
// selection-set marker manufacture, directive holes,
// update ownerId omission, duplicate arguments, nodes
// position shifting, connection endCursor.

import (
	"strings"
	"testing"
)

func TestReviewNoVariableFallbackToDelete(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// Delete field with NO id argument, victim ID only
	// in variables: must not delete.
	body := `{"query":"mutation { deleteDocument { deleted } }","variables":{"id":"` + GlobalID("1") + `"}}`
	_, out := postLab(t, ts, bobAuth, body)
	if !strings.Contains(out, "id argument required") {
		t.Fatalf("fallback delete shape: %s", out)
	}
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query($id: ID!) { node(id: $id) { body } }","variables":{"id":"`+GlobalID("1")+`"}}`)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatal("alice document was deleted via variable fallback")
	}
	// Empty nodes list must not fall back to stray ids.
	body = `{"query":"query { nodes(ids: []) { body } }","variables":{"ids":["` + GlobalID("1") + `"]}}`
	_, out = postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("nodes fallback leaked: %s", out)
	}
}

func TestReviewOperationTypeAndUnknownSibling(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	for name, q := range map[string]string{
		"query delete":        `query($id: ID!) { deleteDocument(id: $id) { deleted } }`,
		"shorthand delete":    `{ deleteDocument(id: "` + GlobalID("1") + `") { deleted } }`,
		"subscription delete": `subscription($id: ID!) { deleteDocument(id: $id) { deleted } }`,
		"unknown sibling":     `mutation($id: ID!) { deleteDocument(id: $id) { deleted } bogus }`,
		"unknown argument":    `mutation($id: ID!) { deleteDocument(id: $id, force: true) { deleted } }`,
		"query in mutation":   `mutation($id: ID!) { node(id: $id) { body } }`,
	} {
		body := `{"query":` + jsonString(q) + `,"variables":{"id":"` + GlobalID("1") + `"}}`
		_, out := postLab(t, ts, bobAuth, body)
		if strings.Contains(out, `"deleted":true`) {
			t.Errorf("%s executed delete: %s", name, out)
		}
	}
	if srv.Requests["deleteDocument"] != 0 {
		t.Fatal("a validation-refused delete executed")
	}
	_, out := postLab(t, ts, bobAuth,
		`{"query":"query($id: ID!) { node(id: $id) { body } }","variables":{"id":"`+GlobalID("1")+`"}}`)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatal("alice document deleted by refused operation")
	}
}

func TestReviewSelectionSetFiltersMarker(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// body not requested: marker must not appear.
	_, out := postLab(t, ts, bobAuth,
		`{"query":"query($id: ID!) { document(id: $id) { id title } }","variables":{"id":"`+GlobalID("1")+`"}}`)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("unrequested body leaked marker: %s", out)
	}
	// Aliased body field returns under its alias.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query($id: ID!) { document(id: $id) { content: body } }","variables":{"id":"`+GlobalID("1")+`"}}`)
	if !strings.Contains(out, `"content":"`+srv.AliceMarker+`"`) {
		t.Fatalf("aliased selection: %s", out)
	}
	// Nested @skip on body suppresses it.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query($id: ID!) { document(id: $id) { id body @skip(if: true) } }","variables":{"id":"`+GlobalID("1")+`"}}`)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("nested @skip body leaked: %s", out)
	}
	// Viewer without body in selection: no marker.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { viewer { documents { id } } }"}`)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("viewer unrequested body leaked: %s", out)
	}
}

func TestReviewDirectiveHoles(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// Inline fragment directive suppresses inner fields.
	body := `{"query":"query($id: ID!) { ... on Query @skip(if: true) { node(id: $id) { body } } }","variables":{"id":"` + GlobalID("1") + `"}}`
	_, out := postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("inline fragment @skip executed: %s", out)
	}
	// Missing directive variable: validation refusal,
	// delete must not run.
	body = `{"query":"mutation($id: ID!, $go: Boolean!) { deleteDocument(id: $id) @skip(if: $go) { deleted } }","variables":{"id":"` + GlobalID("1") + `"}}`
	_, out = postLab(t, ts, bobAuth, body)
	if strings.Contains(out, `"deleted":true`) || srv.Requests["deleteDocument"] != 0 {
		t.Fatalf("missing directive variable executed delete: %s", out)
	}
	// Non-boolean directive condition refused.
	body = `{"query":"query($id: ID!) { node(id: $id) @skip(if: \"yes\") { body } }","variables":{"id":"` + GlobalID("1") + `"}}`
	_, out = postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("non-bool directive executed: %s", out)
	}
}

func TestReviewUpdateOmissionAndShape(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// ownerId omitted: refused (missing check is a
	// different bug than the labelled second-identifier).
	body := `{"query":"mutation($input: UpdateDocumentInput!) { updateDocument(input: $input) { body } }","variables":{"input":{"id":"` +
		GlobalID("1") + `","body":"overwritten"}}}`
	_, out := postLab(t, ts, bobAuth, body)
	if strings.Contains(out, "overwritten") || !strings.Contains(out, "ownerId is required") {
		t.Fatalf("ownerId omission passed: %s", out)
	}
	// Non-string body: validation error, no overwrite.
	body = `{"query":"mutation($input: UpdateDocumentInput!) { updateDocument(input: $input) { body } }","variables":{"input":{"id":"` +
		GlobalID("1") + `","ownerId":"bob","body":42}}}`
	_, out = postLab(t, ts, bobAuth, body)
	if !strings.Contains(out, "body must be a string") {
		t.Fatalf("non-string body shape: %s", out)
	}
	_ = srv
}

func TestReviewDuplicateArgsAndNodesStrict(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// Duplicate argument: validation refusal.
	body := `{"query":"query { document(id: \"` + GlobalID("2") + `\", id: \"` + GlobalID("1") + `\") { body } }"}`
	_, out := postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("duplicate argument executed victim: %s", out)
	}
	// Non-string nodes element: error, no position shift.
	body = `{"query":"query($ids: [ID!]!) { nodes(ids: $ids) { body } }","variables":{"ids":[true,"` + GlobalID("1") + `"]}}`
	_, out = postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, "ids elements must be strings") {
		t.Fatalf("nodes non-string shape: %s", out)
	}
	// Oversized nodes list refused.
	many := make([]string, MaxNodesIDs+1)
	for i := range many {
		many[i] = `"` + GlobalID("1") + `"`
	}
	body = `{"query":"query($ids: [ID!]!) { nodes(ids: $ids) { body } }","variables":{"ids":[` +
		strings.Join(many, ",") + `]}}`
	_, out = postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, "too many ids") {
		t.Fatalf("oversized nodes shape: %s", out)
	}
}

func TestReviewConnectionEndCursor(t *testing.T) {
	_, ts := labServer(t, Defended)
	_, out := postLab(t, ts, bobAuth,
		`{"query":"query { documentsConnection(first: 1) { edges { cursor node { id } } pageInfo { hasNextPage endCursor } } }"}`)
	if strings.Contains(out, `"endCursor":null`) || !strings.Contains(out, `"hasNextPage":true`) {
		t.Fatalf("endCursor must be set when paging: %s", out)
	}
	// Invalid first type refused, not defaulted.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { documentsConnection(first: \"ten\") { edges { cursor } } }"}`)
	if !strings.Contains(out, "first must be a non-negative integer") {
		t.Fatalf("invalid first shape: %s", out)
	}
}
