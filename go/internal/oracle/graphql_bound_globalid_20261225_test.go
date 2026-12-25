package oracle

// Lane F 2026-12-25: object binding vs global-ID forms.
// Probe result before the fix: the binder never equated
// different objects/types (no false confirm), but it also
// treated padded/unpadded/std/URL respellings of one
// encoded Type:local pair as different objects — a false
// downgrade of a true confirmation to INCONCLUSIVE.
// Pinned now: respellings of one encoded pair bind equal
// in ID position (aliases, nodes lists, nested fields,
// batch, literal vs variable); raw vs encoded, gid vs
// base64, service vs service, type vs type, node vs
// direct field, alias order and list/batch order all stay
// different. Ambiguity is a mismatch, never a confirm.

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

func gidBindBody20261225(t *testing.T, query string, vars map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"query": query, "variables": vars})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestGraphQLBindingGlobalIDForms20261225(t *testing.T) {
	padded := base64.StdEncoding.EncodeToString([]byte("Document:1"))
	unpadded := base64.RawStdEncoding.EncodeToString([]byte("Document:1"))
	noteStd := base64.StdEncoding.EncodeToString([]byte("Note:~"))
	noteURL := base64.URLEncoding.EncodeToString([]byte("Note:~"))
	user := base64.StdEncoding.EncodeToString([]byte("User:1"))
	node := `query($id: ID!) { node(id: $id) { id body } }`
	doc := `query($id: ID!) { document(id: $id) { id body } }`
	alias := `query($a: ID!, $b: ID!) { mine: node(id: $a) { id } theirs: node(id: $b) { id } }`
	nodes := `query($ids: [ID!]!) { nodes(ids: $ids) { id } }`
	nested := `query($id: ID!) { viewer { document(id: $id) { id } } }`
	body := func(q string, vars map[string]any) string {
		return gidBindBody20261225(t, q, vars)
	}

	equal := []struct{ name, a, b string }{
		{"padded vs unpadded",
			body(node, map[string]any{"id": padded}),
			body(node, map[string]any{"id": unpadded})},
		{"std vs URL alphabet",
			body(node, map[string]any{"id": noteStd}),
			body(node, map[string]any{"id": noteURL})},
		{"alias respelling",
			body(alias, map[string]any{"a": padded, "b": user}),
			body(alias, map[string]any{"a": unpadded, "b": user})},
		{"nodes respelling",
			body(nodes, map[string]any{"ids": []string{padded, user}}),
			body(nodes, map[string]any{"ids": []string{unpadded, user}})},
		{"nested respelling",
			body(nested, map[string]any{"id": padded}),
			body(nested, map[string]any{"id": unpadded})},
		{"literal vs variable respelling",
			body(`query { node(id: "`+padded+`") { id body } }`, nil),
			body(node, map[string]any{"id": unpadded})},
		{"batch respelling",
			"[" + body(node, map[string]any{"id": padded}) + "]",
			"[" + body(node, map[string]any{"id": unpadded}) + "]"},
		{"input-object respelling",
			body(`query($input: In!) { update(input: $input) { id } }`,
				map[string]any{"input": map[string]any{"id": padded}}),
			body(`query($input: In!) { update(input: $input) { id } }`,
				map[string]any{"input": map[string]any{"id": unpadded}})},
	}
	for _, c := range equal {
		ba, err1 := BindGraphQLRequest("https://example.test/graphql", c.a)
		bb, err2 := BindGraphQLRequest("https://example.test/graphql", c.b)
		if err1 != nil || err2 != nil {
			t.Errorf("%s: bind errors %v / %v", c.name, err1, err2)
			continue
		}
		if ba.Hash != bb.Hash {
			t.Errorf("%s: bindings differ, want same object\n a=%s\n b=%s",
				c.name, c.a, c.b)
		}
	}

	different := []struct{ name, a, b string }{
		{"global vs raw local",
			body(node, map[string]any{"id": padded}),
			body(node, map[string]any{"id": "1"})},
		{"global vs plain pair",
			body(node, map[string]any{"id": padded}),
			body(node, map[string]any{"id": "Document:1"})},
		{"global vs gid",
			body(node, map[string]any{"id": padded}),
			body(node, map[string]any{"id": "gid://lab/Document/1"})},
		{"gid vs other service",
			body(node, map[string]any{"id": "gid://lab/Document/1"}),
			body(node, map[string]any{"id": "gid://other/Document/1"})},
		{"Document vs User type",
			body(node, map[string]any{"id": padded}),
			body(node, map[string]any{"id": user})},
		{"gid Document vs gid User",
			body(node, map[string]any{"id": "gid://lab/Document/1"}),
			body(node, map[string]any{"id": "gid://lab/User/1"})},
		{"leading zero local",
			body(node, map[string]any{"id": padded}),
			body(node, map[string]any{"id": base64.StdEncoding.EncodeToString([]byte("Document:01"))})},
		{"node vs direct field, same ID",
			body(node, map[string]any{"id": padded}),
			body(doc, map[string]any{"id": padded})},
		{"alias swap",
			body(alias, map[string]any{"a": padded, "b": user}),
			body(alias, map[string]any{"a": user, "b": padded})},
		{"nodes order",
			body(nodes, map[string]any{"ids": []string{padded, user}}),
			body(nodes, map[string]any{"ids": []string{user, padded}})},
		{"batch order",
			"[" + body(node, map[string]any{"id": padded}) + "," +
				body(node, map[string]any{"id": user}) + "]",
			"[" + body(node, map[string]any{"id": user}) + "," +
				body(node, map[string]any{"id": padded}) + "]"},
		{"whitespace spelling does not fold",
			body(node, map[string]any{"id": padded}),
			body(node, map[string]any{"id": " " + padded + " "})},
		{"non-canonical trailing bits do not fold",
			body(node, map[string]any{"id": padded}),
			body(node, map[string]any{"id": "RG9jdW1lbnQ6MR=="})},
		{"non-ID argument respelling stays verbatim",
			body(`query($ref: String) { search(ref: $ref) { id } }`,
				map[string]any{"ref": padded}),
			body(`query($ref: String) { search(ref: $ref) { id } }`,
				map[string]any{"ref": unpadded})},
	}
	for _, c := range different {
		ba, err1 := BindGraphQLRequest("https://example.test/graphql", c.a)
		bb, err2 := BindGraphQLRequest("https://example.test/graphql", c.b)
		if err1 != nil || err2 != nil {
			t.Errorf("%s: bind errors %v / %v", c.name, err1, err2)
			continue
		}
		if ba.Hash == bb.Hash {
			t.Errorf("%s: bindings equal, want different (ambiguity must not confirm)",
				c.name)
		}
	}
}

// The respelling fold must work through the full
// ConfirmTwiceGraphQL gate, and a cross-dialect second run
// must still downgrade to INCONCLUSIVE.
func TestConfirmTwiceGraphQLGlobalIDRespelling20261225(t *testing.T) {
	padded := base64.StdEncoding.EncodeToString([]byte("Document:1"))
	unpadded := base64.RawStdEncoding.EncodeToString([]byte("Document:1"))
	node := `query($id: ID!) { node(id: $id) { id body } }`
	decision := boundCanaryDecision()
	run := func(id string) GraphQLBoundRun {
		return GraphQLBoundRun{
			Decision:    decision,
			EndpointURL: "https://example.test/graphql",
			RequestBody: gidBindBody20261225(t, node, map[string]any{"id": id}),
		}
	}
	same := ConfirmTwiceGraphQL(run(padded), run(unpadded)).Decision
	if same.Verdict != Confirmed || !same.Reportable {
		t.Errorf("respelt second run = %+v, want reportable CONFIRMED", same)
	}
	for _, other := range []string{"1", "gid://lab/Document/1",
		base64.StdEncoding.EncodeToString([]byte("User:1"))} {
		out := ConfirmTwiceGraphQL(run(padded), run(other)).Decision
		if out.Verdict != Inconclusive || out.Reportable ||
			out.Rule != RuleGraphQLBindingMismatch {
			t.Errorf("second run id %q = %+v, want INCONCLUSIVE/%s",
				other, out, RuleGraphQLBindingMismatch)
		}
	}
}
