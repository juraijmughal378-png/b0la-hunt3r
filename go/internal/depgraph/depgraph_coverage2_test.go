package depgraph

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were paramMatches' exact-name
// path, ProducerIDFields' components/schemas lookup
// and no-schema return, and BuildDependencyGraph's
// short-producer prefix guard.
func TestParamMatchesExactName(t *testing.T) {
	if !paramMatches("vehicleId", "vehicle_id") {
		t.Fatalf("same normalised name must match")
	}
	if !paramMatches("postId", "id") {
		t.Fatalf("*id parameter against an id field must match")
	}
	if paramMatches("name", "id") {
		t.Fatalf("non-id parameter must not match an id field")
	}
	if paramMatches("name", "title") {
		t.Fatalf("unrelated names must not match")
	}
}

func TestProducerIDFieldsComponentsAndNoSchema(t *testing.T) {
	// A $ref into components.schemas: the components
	// map must be consulted, not just the inline schema.
	specWithComponents := map[string]any{
		"components": map[string]any{
			"schemas": map[string]any{
				"User": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"id":   map[string]any{"type": "string"},
						"name": map[string]any{"type": "string"},
					},
				},
			},
		},
		"paths": map[string]any{
			"/api/users": map[string]any{
				"get": map[string]any{
					"responses": map[string]any{
						"200": map[string]any{
							"content": map[string]any{
								"application/json": map[string]any{
									"schema": map[string]any{"$ref": "#/components/schemas/User"},
								},
							},
						},
					},
				},
			},
		},
	}
	fields := ProducerIDFields(specWithComponents, models.Operation{Method: "GET", Path: "/api/users"})
	if !fields["id"] || fields["name"] {
		t.Fatalf("component-ref fields = %v, want only id", fields)
	}
	// An operation with no response schema yields no
	// fields.
	fields = ProducerIDFields(spec(), models.Operation{Method: "GET", Path: "/api/plain"})
	if len(fields) != 0 {
		t.Fatalf("no-schema fields = %v, want empty", fields)
	}
	// An unknown operation yields no fields either.
	fields = ProducerIDFields(spec(), models.Operation{Method: "GET", Path: "/api/nope"})
	if len(fields) != 0 {
		t.Fatalf("unknown-op fields = %v, want empty", fields)
	}
}

func TestShortProducerSkippedByPrefixGuard(t *testing.T) {
	// Producer /api declares an id but its path is
	// shorter than the consumer's prefix
	// (api/v1/orders): the prefix guard skips it, so
	// the consumer stays unresolved instead of
	// matching on a partial prefix.
	spec := map[string]any{
		"paths": map[string]any{
			"/api": map[string]any{
				"get": map[string]any{
					"responses": map[string]any{
						"200": map[string]any{
							"content": map[string]any{
								"application/json": map[string]any{
									"schema": map[string]any{
										"type": "object",
										"properties": map[string]any{
											"id": map[string]any{"type": "string"},
										},
									},
								},
							},
						},
					},
				},
			},
			"/api/v1/orders/{orderId}": map[string]any{
				"get": map[string]any{
					"responses": map[string]any{
						"200": map[string]any{
							"content": map[string]any{
								"application/json": map[string]any{
									"schema": map[string]any{
										"type": "object",
										"properties": map[string]any{
											"id": map[string]any{"type": "string"},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}
	graph := BuildDependencyGraph(spec)
	if len(graph.Edges) != 0 {
		t.Fatalf("edges = %+v, want none", graph.Edges)
	}
	if len(graph.Unresolved) != 1 || graph.Unresolved[0].Path != "/api/v1/orders/{orderId}" {
		t.Fatalf("unresolved = %+v, want the consumer", graph.Unresolved)
	}
}
