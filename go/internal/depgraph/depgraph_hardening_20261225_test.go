package depgraph

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave5zSpec(prefix string, idSchema map[string]any) map[string]any {
	return map[string]any{"paths": map[string]any{
		prefix + "/posts": map[string]any{"post": map[string]any{
			"responses": map[string]any{"201": map[string]any{
				"content": map[string]any{"application/json": map[string]any{
					"schema": map[string]any{"type": "object",
						"properties": map[string]any{"id": idSchema}},
				}},
			}},
		}},
		prefix + "/posts/{postId}": map[string]any{"get": map[string]any{
			"responses": map[string]any{"200": map[string]any{}},
		}},
	}}
}

// Wave5 Lane Z (2026-12-25): a boolean/object/array/null
// or writeOnly id field manufactured a producer, marking
// the consumer false-covered (resolved) though no
// identifier can ever be read from it.
func TestWave5ZNonScalarIDNotProducer(t *testing.T) {
	for _, schema := range []map[string]any{
		{"type": "boolean"},
		{"type": "object", "properties": map[string]any{
			"nested": map[string]any{"type": "string"}}},
		{"type": "array", "items": map[string]any{"type": "string"}},
		{"type": "null"},
		{"type": []any{"boolean", "null"}},
		{"type": "string", "writeOnly": true},
	} {
		spec := wave5zSpec("/api", schema)
		fields := ProducerIDFields(spec, models.Operation{Method: "POST", Path: "/api/posts"})
		if fields["id"] {
			t.Fatalf("schema %v: id is a producer field: %v", schema, fields)
		}
		graph := BuildDependencyGraph(spec)
		if len(graph.Edges) != 0 || len(graph.Unresolved) != 1 {
			t.Fatalf("schema %v: graph=%+v, want no edge, one unresolved", schema, graph)
		}
	}
	// Scalar, untyped and nullable-scalar ids still produce.
	for _, schema := range []map[string]any{
		{"type": "string"}, {"type": "integer"}, {},
		{"type": []any{"string", "null"}},
	} {
		graph := BuildDependencyGraph(wave5zSpec("/api", schema))
		if len(graph.Edges) != 1 || len(graph.Unresolved) != 0 {
			t.Fatalf("schema %v: graph=%+v, want one edge", schema, graph)
		}
	}
}

// A plain sk- key as a path segment printed verbatim in
// edge producer/consumer paths and Via.
func TestWave5ZSecretSegmentNotPrinted(t *testing.T) {
	secret := "sk-" + "abcdefghijklmnopqrstuvwx"
	graph := BuildDependencyGraph(
		wave5zSpec("/api/"+secret, map[string]any{"type": "string"}))
	if len(graph.Edges) != 1 {
		t.Fatalf("graph=%+v, want one edge", graph)
	}
	edge := graph.Edges[0]
	if strings.Contains(edge.Producer.Path, secret) ||
		strings.Contains(edge.Consumer.Path, secret) ||
		strings.Contains(edge.Via, secret) {
		t.Fatalf("secret leaked: %+v", edge)
	}
}
