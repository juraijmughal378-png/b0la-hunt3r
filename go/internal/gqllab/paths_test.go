package gqllab

// 2026-12-20: nodes(ids:) bulk, aliased node, JSON-array
// batch, fragment and literal-ID paths. The mode matrix
// itself is asserted through RunProofs in
// gqllab_test.go; these tests pin the wire shapes the
// oracle judging depends on (partial data per alias,
// per-element batch results, error paths) and the
// parser refusals that keep a comment/string mention of
// deleteDocument from ever routing to delete.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func postLab(t *testing.T, ts *httptest.Server, auth, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/graphql", strings.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func labServer(t *testing.T, mode Mode) (*Server, *httptest.Server) {
	t.Helper()
	srv, err := New(mode)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts
}

const bobAuth = "Bearer " + bobToken

func TestNodesMixedListPartialData(t *testing.T) {
	srv, ts := labServer(t, Defended)
	body := `{"query":"query($ids: [ID!]!) { nodes(ids: $ids) { id body } }","variables":{"ids":["` +
		GlobalID("2") + `","` + GlobalID("1") + `","` + GlobalID("99") + `"]}}`
	code, out := postLab(t, ts, bobAuth, body)
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatal("victim marker leaked through defended nodes")
	}
	if !strings.Contains(out, srv.BobMarker) {
		t.Fatal("own document missing from nodes result")
	}
	var decoded struct {
		Data struct {
			Nodes []any `json:"nodes"`
		} `json:"data"`
		Errors []struct {
			Path []any `json:"path"`
		} `json:"errors"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Data.Nodes) != 3 || decoded.Data.Nodes[1] != nil || decoded.Data.Nodes[2] != nil {
		t.Fatalf("nodes shape: %s", out)
	}
	if len(decoded.Errors) != 1 || len(decoded.Errors[0].Path) != 2 {
		t.Fatalf("want one FORBIDDEN with [nodes 1] path: %s", out)
	}
}

func TestAliasMixedOwnAndVictimDefended(t *testing.T) {
	srv, ts := labServer(t, Defended)
	body := `{"query":"query($own: ID!, $victim: ID!) { mine: node(id: $own) { body } theirs: node(id: $victim) { body } }","variables":{"own":"` +
		GlobalID("2") + `","victim":"` + GlobalID("1") + `"}}`
	_, out := postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatal("victim marker leaked through defended alias")
	}
	if !strings.Contains(out, srv.BobMarker) || !strings.Contains(out, `"theirs":null`) {
		t.Fatalf("partial-data alias shape wrong: %s", out)
	}
	if !strings.Contains(out, `"path":["theirs"]`) {
		t.Fatalf("error path must name the victim alias: %s", out)
	}
}

func TestBatchPerElementJudging(t *testing.T) {
	srv, ts := labServer(t, Defended)
	one := `{"query":"query($id: ID!) { node(id: $id) { body } }","variables":{"id":"`
	body := "[" + one + GlobalID("2") + `"}},` + one + GlobalID("1") + `"}}]`
	code, out := postLab(t, ts, bobAuth, body)
	if code != 200 || strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, srv.BobMarker) {
		t.Fatalf("defended batch: code=%d out=%s", code, out)
	}
	var elems []map[string]any
	if err := json.Unmarshal([]byte(out), &elems); err != nil || len(elems) != 2 {
		t.Fatalf("batch must answer an array of 2: %s", out)
	}
	// Vulnerable batch leaks the victim element.
	srv2, ts2 := labServer(t, Vulnerable)
	_, out2 := postLab(t, ts2, bobAuth, body)
	if !strings.Contains(out2, srv2.AliceMarker) {
		t.Fatal("vulnerable batch did not leak victim marker")
	}
	// Unauthenticated batch leaks nothing in any mode.
	_, out3 := postLab(t, ts2, "", body)
	if strings.Contains(out3, srv2.AliceMarker) || strings.Contains(out3, srv2.BobMarker) {
		t.Fatal("unauthenticated batch leaked a marker")
	}
}

func TestBatchRefusals(t *testing.T) {
	_, ts := labServer(t, Vulnerable)
	for name, body := range map[string]string{
		"empty":      `[]`,
		"not ops":    `[1,2]`,
		"oversized":  "[" + strings.Repeat(`{"query":"{ viewer { documents { id } } }"},`, MaxBatch) + `{"query":"{ viewer { documents { id } } }"}]`,
		"bad json":   `[{`,
		"empty op":   `[{"query":""}]`,
		"mixed junk": `[{"query":"{ viewer { documents { id } } }"},42]`,
	} {
		code, out := postLab(t, ts, bobAuth, body)
		if name == "empty op" {
			// One bad element answers its own error
			// element; it must not leak or 500.
			if code != 200 || !strings.Contains(out, "BAD_REQUEST") {
				t.Errorf("%s: code=%d out=%s", name, code, out)
			}
			continue
		}
		if code != 400 {
			t.Errorf("%s: code=%d out=%s, want 400", name, code, out)
		}
	}
}

func TestLiteralAndFragmentReads(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	_, out := postLab(t, ts, bobAuth,
		`{"query":"query { document(id: \"`+GlobalID("1")+`\") { body } }"}`)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatal("literal-ID read did not leak in vulnerable mode")
	}
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query($id: ID!) { document(id: $id) { ...DocFields } } fragment DocFields on Document { body }","variables":{"id":"`+GlobalID("1")+`"}}`)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatal("fragment read did not leak in vulnerable mode")
	}
	// Literal ID list on nodes.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { nodes(ids: [\"`+GlobalID("1")+`\"]) { body } }"}`)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatal("literal nodes list did not leak in vulnerable mode")
	}
}

func TestCommentAndStringNeverRouteToDelete(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// Comment naming the mutation beside a document read.
	body := `{"query":"query($id: ID!) { document(id: $id) { body } } # deleteDocument","variables":{"id":"` + GlobalID("1") + `"}}`
	_, out := postLab(t, ts, bobAuth, body)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatal("document read broken by trailing comment")
	}
	if srv.Requests["deleteDocument"] != 0 {
		t.Fatal("comment routed to delete")
	}
	// String argument containing the mutation name.
	body = `{"query":"query { document(id: \"deleteDocument\") { body } }"}`
	postLab(t, ts, bobAuth, body)
	if srv.Requests["deleteDocument"] != 0 {
		t.Fatal("string literal routed to delete")
	}
	// Document still exists afterwards.
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query($id: ID!) { node(id: $id) { body } }","variables":{"id":"`+GlobalID("1")+`"}}`)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatal("alice document was deleted by a comment/string")
	}
}

func TestOperationNameSelection(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	q := `query ReadDoc($id: ID!) { document(id: $id) { body } } mutation Del($id: ID!) { deleteDocument(id: $id) { deleted } }`
	// No operationName with two operations: refused,
	// and the delete must not run.
	body := `{"query":` + jsonString(q) + `,"variables":{"id":"` + GlobalID("1") + `"}}`
	_, out := postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) || srv.Requests["deleteDocument"] != 0 {
		t.Fatalf("ambiguous multi-operation document executed: %s", out)
	}
	// Named read operation runs only the read.
	body = `{"query":` + jsonString(q) + `,"operationName":"ReadDoc","variables":{"id":"` + GlobalID("1") + `"}}`
	_, out = postLab(t, ts, bobAuth, body)
	if !strings.Contains(out, srv.AliceMarker) || srv.Requests["deleteDocument"] != 0 {
		t.Fatalf("named operation wrong: %s", out)
	}
	// Unknown operationName refused.
	body = `{"query":` + jsonString(q) + `,"operationName":"Nope","variables":{"id":"` + GlobalID("1") + `"}}`
	_, out = postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("unknown operationName executed: %s", out)
	}
}

func jsonString(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}

func TestParseRootFieldsShapes(t *testing.T) {
	_, fields, _, _, _, _, err := parseRootFields(
		`query($a: ID!) { mine: node(id: $a) { id } nodes(ids: ["x", $a]) { id } viewer { documents { id } } }`, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(fields) != 3 || fields[0].Key != "mine" || fields[0].Name != "node" ||
		fields[1].Name != "nodes" || fields[2].Name != "viewer" {
		t.Fatalf("fields: %+v", fields)
	}
	ids := fields[1].argStrings("ids", map[string]any{"a": "y"})
	// Literal list entries resolve, including a
	// $variable inside the list (gqlpaths renders
	// nodes(ids: [$id])).
	if len(ids) != 2 || ids[0] != "x" || ids[1] != "y" {
		t.Fatalf("ids: %v", ids)
	}
	for _, bad := range []string{
		``, `{`, `query { document(id: ) { id } }`,
		`query { ...DocFields }`, `schema { query: Q }`,
		`query { document(id: "unterminated) { id } }`,
	} {
		if _, _, _, _, _, _, err := parseRootFields(bad, ""); err == nil {
			t.Errorf("accepted bad document %q", bad)
		}
	}
}

func FuzzParseRootFieldsNeverPanics(f *testing.F) {
	f.Add(`query { document(id: "1") { id } }`)
	f.Add(`mutation { deleteDocument(id: "1") { deleted } }`)
	f.Add(`query { a: node(id: "x") { id } b: nodes(ids: ["y"]) { id } } # deleteDocument`)
	f.Add(`[{"query":"{ viewer { id } }"}]`)
	f.Fuzz(func(t *testing.T, doc string) {
		_, fields, _, _, _, _, err := parseRootFields(doc, "")
		if err != nil {
			return
		}
		for _, fld := range fields {
			if fld.Key == "" || fld.Name == "" {
				t.Fatalf("empty field from %q", doc)
			}
			_ = fld.argString("id", nil)
			_ = fld.argStrings("ids", nil)
		}
	})
}

func TestDuplicateResponseKeyRefused(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// Same alias twice: victim first, own second. A
	// last-wins map would hide the leak; a validating
	// server refuses the operation whole.
	body := `{"query":"query($own: ID!, $victim: ID!) { x: node(id: $victim) { body } x: node(id: $own) { body } }","variables":{"own":"` +
		GlobalID("2") + `","victim":"` + GlobalID("1") + `"}}`
	_, out := postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, "duplicate response key") {
		t.Fatalf("duplicate key not refused: %s", out)
	}
}

func TestMissingVariableRefusedNotDefendedShape(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	body := `{"query":"query($id: ID!) { node(id: $id) { body } }","variables":{}}`
	_, out := postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, "missing variable") {
		t.Fatalf("missing variable shape: %s", out)
	}
	// Non-string variable value is likewise a
	// validation shape, not an object lookup.
	body = `{"query":"query($id: ID!) { node(id: $id) { body } }","variables":{"id":42}}`
	_, out = postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("numeric id leaked: %s", out)
	}
}

func TestBatchDeleteThenReadOrdering(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// Sequential batch semantics: delete element runs
	// before the read element, so the read sees the
	// object gone. Judging a batch as unordered would
	// misread this shape.
	body := `[{"query":"mutation($id: ID!) { deleteDocument(id: $id) { deleted } }","variables":{"id":"` + GlobalID("1") + `"}},` +
		`{"query":"query($id: ID!) { node(id: $id) { body } }","variables":{"id":"` + GlobalID("1") + `"}}]`
	_, out := postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, `"deleted":true`) {
		t.Fatalf("batch ordering: %s", out)
	}
	srv.Replant()
	// Defended batch delete is refused per element and
	// state stays intact for the read element.
	srv2, ts2 := labServer(t, Defended)
	_, out = postLab(t, ts2, bobAuth, body)
	if !strings.Contains(out, "FORBIDDEN") {
		t.Fatalf("defended batch delete: %s", out)
	}
	_ = srv2
}

func TestNodesEmptyAndDuplicateIDs(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	_, out := postLab(t, ts, bobAuth,
		`{"query":"query($ids: [ID!]!) { nodes(ids: $ids) { body } }","variables":{"ids":[]}}`)
	if !strings.Contains(out, `"nodes":[]`) || strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("empty nodes: %s", out)
	}
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query($ids: [ID!]!) { nodes(ids: $ids) { body } }","variables":{"ids":["`+
			GlobalID("1")+`","`+GlobalID("1")+`"]}}`)
	if strings.Count(out, srv.AliceMarker) != 2 {
		t.Fatalf("duplicate ids must resolve per position: %s", out)
	}
}

func TestUpdateSecondIdentifierWireShape(t *testing.T) {
	upd := func(ownerID, id string) string {
		return `{"query":"mutation($input: UpdateDocumentInput!) { updateDocument(input: $input) { id body owner } }","variables":{"input":{"id":"` +
			id + `","ownerId":"` + ownerID + `","body":"overwritten"}}}`
	}
	// Vulnerable: naming yourself in ownerId passes the
	// misplaced check for alice's document ID.
	srv, ts := labServer(t, Vulnerable)
	_, out := postLab(t, ts, bobAuth, upd("bob", GlobalID("1")))
	if !strings.Contains(out, "overwritten") {
		t.Fatalf("second-identifier update did not land: %s", out)
	}
	srv.Replant()
	// Naming someone else fails even vulnerable: the
	// check exists, its identity source is wrong.
	_, out = postLab(t, ts, bobAuth, upd("alice", GlobalID("1")))
	if !strings.Contains(out, "FORBIDDEN") || strings.Contains(out, "overwritten") {
		t.Fatalf("mismatched ownerId must be refused: %s", out)
	}
	// Defended: session identity decides; ownerId is
	// ignored, so naming yourself does not help, and
	// updating your OWN document still works.
	srv2, ts2 := labServer(t, Defended)
	_, out = postLab(t, ts2, bobAuth, upd("bob", GlobalID("1")))
	if !strings.Contains(out, "FORBIDDEN") {
		t.Fatalf("defended cross-owner update: %s", out)
	}
	_, out = postLab(t, ts2, bobAuth, upd("alice", GlobalID("2")))
	if !strings.Contains(out, "overwritten") {
		t.Fatalf("defended own update must work: %s", out)
	}
	_ = srv2
	// Literal input object form resolves nested values.
	srv3, ts3 := labServer(t, Vulnerable)
	_, out = postLab(t, ts3, bobAuth,
		`{"query":"mutation { updateDocument(input: {id: \"`+GlobalID("1")+`\", ownerId: \"bob\", body: \"literal\"}) { body } }"}`)
	if !strings.Contains(out, "literal") {
		t.Fatalf("literal input update: %s", out)
	}
	_ = srv3
}

func TestSkipIncludeDirectives(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// @skip(if: true) suppresses execution entirely:
	// no marker, no response key, no request counted.
	body := `{"query":"query($id: ID!) { node(id: $id) @skip(if: true) { body } }","variables":{"id":"` + GlobalID("1") + `"}}`
	_, out := postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) || strings.Contains(out, `"node"`) {
		t.Fatalf("@skip(true) executed: %s", out)
	}
	if srv.Requests["node"] != 0 {
		t.Fatal("skipped field counted as executed")
	}
	// @include(if: false) likewise; variable-driven.
	body = `{"query":"query($id: ID!, $show: Boolean!) { node(id: $id) @include(if: $show) { body } }","variables":{"id":"` + GlobalID("1") + `","show":false}}`
	_, out = postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("@include(false) executed: %s", out)
	}
	// @skip(if: false) / @include(if: true) execute.
	body = `{"query":"query($id: ID!) { node(id: $id) @skip(if: false) @include(if: true) { body } }","variables":{"id":"` + GlobalID("1") + `"}}`
	_, out = postLab(t, ts, bobAuth, body)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("included field did not execute: %s", out)
	}
	// Mixed aliases: victim alias skipped, own served.
	body = `{"query":"query($own: ID!, $victim: ID!) { mine: node(id: $own) { body } theirs: node(id: $victim) @skip(if: true) { body } }","variables":{"own":"` +
		GlobalID("2") + `","victim":"` + GlobalID("1") + `"}}`
	_, out = postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, srv.BobMarker) {
		t.Fatalf("mixed skip aliases: %s", out)
	}
}

func TestVariableDefaultsExecute(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	// Default ID in the operation, envelope omits it:
	// not a missing variable; the default executes.
	body := `{"query":"query($id: ID! = \"` + GlobalID("1") + `\") { node(id: $id) { body } }","variables":{}}`
	_, out := postLab(t, ts, bobAuth, body)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("variable default did not execute: %s", out)
	}
	// Envelope value overrides the default.
	body = `{"query":"query($id: ID! = \"` + GlobalID("1") + `\") { node(id: $id) { body } }","variables":{"id":"` + GlobalID("2") + `"}}`
	_, out = postLab(t, ts, bobAuth, body)
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, srv.BobMarker) {
		t.Fatalf("envelope must override default: %s", out)
	}
	// Default list for nodes.
	body = `{"query":"query($ids: [ID!] = [\"` + GlobalID("1") + `\"]) { nodes(ids: $ids) { body } }","variables":{}}`
	_, out = postLab(t, ts, bobAuth, body)
	if !strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("default list did not execute: %s", out)
	}
}

func TestDocumentsConnectionPagination(t *testing.T) {
	srv, ts := labServer(t, Defended)
	q := func(first int, after string) string {
		body := `{"query":"query($first: Int!, $after: String) { documentsConnection(first: $first, after: $after) { edges { cursor node { body } } pageInfo { hasNextPage } } }","variables":{"first":` + itoa(first)
		if after != "" {
			body += `,"after":"` + after + `"`
		}
		return body + `}}`
	}
	// Defended: bob pages only own + shared, never alice.
	_, out := postLab(t, ts, bobAuth, q(10, ""))
	if strings.Contains(out, srv.AliceMarker) || !strings.Contains(out, srv.BobMarker) {
		t.Fatalf("defended connection: %s", out)
	}
	// Pagination mechanics as alice: first page 1 edge,
	// cursor advances, hasNextPage flips at the end.
	aliceAuth := "Bearer " + aliceToken
	_, page1 := postLab(t, ts, aliceAuth, q(1, ""))
	var decoded struct {
		Data struct {
			Conn struct {
				Edges []struct {
					Cursor string `json:"cursor"`
				} `json:"edges"`
				PageInfo struct {
					HasNext bool `json:"hasNextPage"`
				} `json:"pageInfo"`
			} `json:"documentsConnection"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(page1), &decoded); err != nil ||
		len(decoded.Data.Conn.Edges) != 1 || !decoded.Data.Conn.PageInfo.HasNext {
		t.Fatalf("page1: %s err=%v", page1, err)
	}
	_, page2 := postLab(t, ts, aliceAuth, q(10, decoded.Data.Conn.Edges[0].Cursor))
	if strings.Count(page2, `"cursor"`) != 1 {
		t.Fatalf("page2 must hold the remaining visible doc: %s", page2)
	}
	// Invalid cursor is an error, not a silent first page.
	_, out = postLab(t, ts, bobAuth, q(10, "not-a-cursor"))
	if !strings.Contains(out, "invalid cursor") || strings.Contains(out, srv.BobMarker) {
		t.Fatalf("invalid cursor shape: %s", out)
	}
	// Vulnerable connection leaks alice inside an edge.
	srv2, ts2 := labServer(t, Vulnerable)
	_, out = postLab(t, ts2, bobAuth, q(10, ""))
	if !strings.Contains(out, srv2.AliceMarker) {
		t.Fatalf("vulnerable connection: %s", out)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	if neg {
		return "-" + string(digits)
	}
	return string(digits)
}

func TestLabServesIntrospection(t *testing.T) {
	_, ts := labServer(t, Defended)
	_, out := postLab(t, ts, bobAuth,
		`{"query":"query { __schema { queryType { fields { name } } mutationType { fields { name } } } }"}`)
	for _, want := range []string{"document", "node", "nodes", "deleteDocument", "updateDocument"} {
		if !strings.Contains(out, want) {
			t.Fatalf("introspection missing %s: %s", want, out)
		}
	}
	_, out = postLab(t, ts, bobAuth,
		`{"query":"query { __type(name: \"Document\") { name fields { name } } }"}`)
	if !strings.Contains(out, "body") {
		t.Fatalf("__type Document: %s", out)
	}
	// Introspection carries no document data.
	if strings.Contains(out, "alice") {
		t.Fatalf("introspection leaked data: %s", out)
	}
}

func TestDemoIdentitiesYAMLShape(t *testing.T) {
	yaml := DemoIdentitiesYAML()
	for _, want := range []string{"label: alice", "label: bob", "Bearer ", "loopback", "throwaway"} {
		if !strings.Contains(strings.ToLower(yaml), strings.ToLower(want)) {
			t.Fatalf("identities YAML missing %q", want)
		}
	}
}
