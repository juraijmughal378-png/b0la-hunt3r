package depgraph

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 11 (2026-12-16): adversarial FP/TP/boundary cases.
// Every behaviour change below was confirmed failing first.

func hardeningOp(status string, schema map[string]any) map[string]any {
	return map[string]any{"responses": map[string]any{
		status: map[string]any{"content": map[string]any{
			"application/json": map[string]any{"schema": schema},
		}},
	}}
}

func hardeningProps(names ...string) map[string]any {
	props := map[string]any{}
	for _, name := range names {
		props[name] = map[string]any{"type": "string"}
	}
	return map[string]any{"type": "object", "properties": props}
}

func hardeningSpec(paths map[string]any) map[string]any {
	return map[string]any{"openapi": "3.0.1", "paths": paths}
}

// A create that answers 201 (the canonical producer) or 202 must
// feed consumers; the doc promises the 2xx schema, not only 200.
// A bare {id}/{uuid} consumer parameter is fed by a named id field
// (postId/postUuid), and postUuid is itself an id-like field.
func TestHardeningCreatedProducerAndBareIDParam(t *testing.T) {
	s := hardeningSpec(map[string]any{
		"/api/posts": map[string]any{
			"post": hardeningOp("201", hardeningProps("postId", "title")),
		},
		"/api/posts/{id}": map[string]any{
			"get": hardeningOp("200", hardeningProps("title")),
		},
		"/api/docs": map[string]any{
			"post": hardeningOp("202", hardeningProps("docUuid")),
		},
		"/api/docs/{uuid}": map[string]any{
			"get": hardeningOp("200", hardeningProps("title")),
		},
	})
	graph := BuildDependencyGraph(s)
	if len(graph.Edges) != 2 || len(graph.Unresolved) != 0 {
		t.Fatalf("edges=%+v unresolved=%+v, want 2 edges, none unresolved", graph.Edges, graph.Unresolved)
	}
	byConsumer := map[string]string{}
	for _, e := range graph.Edges {
		byConsumer[e.Consumer.Path] = e.IDField
	}
	if byConsumer["/api/posts/{id}"] != "postId" || byConsumer["/api/docs/{uuid}"] != "docUuid" {
		t.Fatalf("id fields = %v, want postId/docUuid", byConsumer)
	}
	// 201-only producer fields are visible directly too.
	fields := ProducerIDFields(s, models.Operation{Method: "POST", Path: "/api/posts"})
	if !fields["postId"] {
		t.Fatalf("ProducerIDFields(201 op) = %v, want postId", fields)
	}
}

// Words that merely end in the letters "id" (valid, paid, grid,
// android, hybrid) are not identifiers and must not manufacture
// producers or feed a parameter; concatenated userid still counts.
func TestHardeningNonIDWordsEndingInID(t *testing.T) {
	s := hardeningSpec(map[string]any{
		"/api/checks": map[string]any{
			"post": hardeningOp("200", hardeningProps("valid", "paid", "grid", "android", "hybrid")),
		},
		"/api/checks/{checkId}": map[string]any{
			"get": hardeningOp("200", hardeningProps("valid")),
		},
		"/api/users": map[string]any{
			"post": hardeningOp("200", hardeningProps("userid")),
		},
		"/api/users/{userId}": map[string]any{
			"get": hardeningOp("200", hardeningProps("name")),
		},
	})
	graph := BuildDependencyGraph(s)
	if len(graph.Edges) != 1 || graph.Edges[0].Consumer.Path != "/api/users/{userId}" {
		t.Fatalf("edges = %+v, want only the userid edge", graph.Edges)
	}
	if len(graph.Unresolved) != 1 || graph.Unresolved[0].Path != "/api/checks/{checkId}" {
		t.Fatalf("unresolved = %+v, want the checks consumer", graph.Unresolved)
	}
	if paramMatches("valid", "id") {
		t.Fatal("param {valid} must not be fed by an id field")
	}
}

// A nested relation's id (author.id) is not the created object's
// id; an envelope's data.id / data[*].id is.
func TestHardeningNestedRelationIDIsNotProducer(t *testing.T) {
	nested := map[string]any{"type": "object", "properties": map[string]any{
		"title":  map[string]any{"type": "string"},
		"author": hardeningProps("id", "name"),
	}}
	envelope := map[string]any{"type": "object", "properties": map[string]any{
		"data": hardeningProps("id"),
	}}
	s := hardeningSpec(map[string]any{
		"/api/posts":        map[string]any{"post": hardeningOp("200", nested)},
		"/api/posts/{id}":   map[string]any{"get": hardeningOp("200", hardeningProps("title"))},
		"/api/widgets":      map[string]any{"post": hardeningOp("200", envelope)},
		"/api/widgets/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("title"))},
	})
	graph := BuildDependencyGraph(s)
	if len(graph.Edges) != 1 || graph.Edges[0].Consumer.Path != "/api/widgets/{id}" {
		t.Fatalf("edges = %+v, want only the envelope edge", graph.Edges)
	}
	if len(graph.Unresolved) != 1 || graph.Unresolved[0].Path != "/api/posts/{id}" {
		t.Fatalf("unresolved = %+v, want posts (author.id is not a producer)", graph.Unresolved)
	}
}

// OpenAPI templating allows a parameter inside a segment
// ({postId}.json, file-{id}); those consumers are parameterised.
func TestHardeningEmbeddedParamSegment(t *testing.T) {
	s := hardeningSpec(map[string]any{
		"/api/posts":               map[string]any{"post": hardeningOp("200", hardeningProps("id"))},
		"/api/posts/{postId}.json": map[string]any{"get": hardeningOp("200", hardeningProps("title"))},
		"/api/files":               map[string]any{"post": hardeningOp("200", hardeningProps("id"))},
		"/api/files/file-{id}":     map[string]any{"get": hardeningOp("200", hardeningProps("title"))},
	})
	graph := BuildDependencyGraph(s)
	if len(graph.Edges) != 2 || len(graph.Unresolved) != 0 {
		t.Fatalf("edges=%+v unresolved=%+v, want both embedded-param consumers fed", graph.Edges, graph.Unresolved)
	}
}

// Huge spec: many collections must still resolve exactly (the
// producer lookup is indexed by prefix, not a quadratic scan),
// and unicode/empty-ish specs stay quiet.
func TestHardeningHugeSpecAndEmpty(t *testing.T) {
	paths := map[string]any{}
	for i := 0; i < 4000; i++ {
		base := fmt.Sprintf("/api/r%d", i)
		paths[base] = map[string]any{"post": hardeningOp("201", hardeningProps("id"))}
		paths[base+"/{id}"] = map[string]any{"get": hardeningOp("200", hardeningProps("name"))}
	}
	graph := BuildDependencyGraph(hardeningSpec(paths))
	if len(graph.Edges) != 4000 || len(graph.Unresolved) != 0 {
		t.Fatalf("edges=%d unresolved=%d, want 4000/0", len(graph.Edges), len(graph.Unresolved))
	}
	if g := BuildDependencyGraph(nil); len(g.Edges) != 0 || len(g.Unresolved) != 0 {
		t.Fatalf("nil spec graph = %+v", g)
	}
	if g := BuildDependencyGraph(map[string]any{"paths": "nope"}); len(g.Edges) != 0 {
		t.Fatalf("malformed spec graph = %+v", g)
	}
	// A very long parameter name still matches its field.
	long := strings.Repeat("x", 5000) + "Id"
	s := hardeningSpec(map[string]any{
		"/api/long":                map[string]any{"post": hardeningOp("200", hardeningProps(long))},
		"/api/long/{" + long + "}": map[string]any{"get": hardeningOp("200", hardeningProps("name"))},
	})
	if g := BuildDependencyGraph(s); len(g.Edges) != 1 {
		t.Fatalf("long-name edges = %+v", g.Edges)
	}
}
