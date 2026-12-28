package depgraph

import "testing"

// Wave Z (2026-12-28): a genuine Swagger 2.0 spec
// declares the response schema directly under the
// status (responses.201.schema) and reusable schemas
// under definitions (#/definitions/Post), not the
// OpenAPI 3 content/components shape. Reading only
// the latter produced an empty graph with every
// consumer falsely unresolved.
func TestReview20261228bSwagger2Producer(t *testing.T) {
	spec := map[string]any{
		"swagger":  "2.0",
		"basePath": "/api",
		"paths": map[string]any{
			"/posts": map[string]any{
				"post": map[string]any{"responses": map[string]any{
					"201": map[string]any{
						"description": "created",
						"schema": map[string]any{
							"$ref": "#/definitions/Post"},
					},
				}},
			},
			"/posts/{postId}": map[string]any{
				"get": map[string]any{"responses": map[string]any{
					"200": map[string]any{
						"description": "ok",
						"schema": map[string]any{
							"$ref": "#/definitions/Post"},
					},
				}},
			},
			// Lookalike: only a nested relation's id is
			// declared, so this consumer stays unresolved.
			"/authors": map[string]any{
				"post": map[string]any{"responses": map[string]any{
					"201": map[string]any{
						"description": "created",
						"schema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"author": map[string]any{
									"$ref": "#/definitions/Post"},
							},
						},
					},
				}},
			},
			"/authors/{authorId}": map[string]any{
				"get": map[string]any{"responses": map[string]any{
					"200": map[string]any{"description": "ok"},
				}},
			},
		},
		"definitions": map[string]any{
			"Post": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id": map[string]any{"type": "integer"},
				},
			},
		},
	}
	graph := BuildDependencyGraph(spec)
	if len(graph.Edges) != 1 || graph.Edges[0].IDField != "id" ||
		graph.Edges[0].Consumer.Path != "/api/posts/{postId}" {
		t.Fatalf("swagger 2.0 producer must feed consumer: %+v", graph)
	}
	if len(graph.Unresolved) != 1 ||
		graph.Unresolved[0].Path != "/api/authors/{authorId}" {
		t.Fatalf("nested relation id must not resolve: %+v", graph)
	}
	// Positive control: the OpenAPI 3 shape still works.
	oas3 := map[string]any{
		"openapi": "3.0.0",
		"paths": map[string]any{
			"/posts": map[string]any{
				"post": map[string]any{"responses": reviewResponses()},
			},
			"/posts/{postId}": map[string]any{
				"get": map[string]any{"responses": reviewResponses()},
			},
		},
	}
	if graph := BuildDependencyGraph(oas3); len(graph.Edges) != 1 ||
		len(graph.Unresolved) != 0 {
		t.Fatalf("openapi 3 control: %+v", graph)
	}
}
