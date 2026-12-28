package depgraph

import "testing"

func reviewResponses() map[string]any {
	return map[string]any{
		"201": map[string]any{
			"content": map[string]any{
				"application/json": map[string]any{
					"schema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"id": map[string]any{"type": "integer"},
						},
					},
				},
			},
		},
	}
}

// Wave K (2026-12-28): coverage prepends the servers /
// basePath prefix to operation paths, but the details
// lookup searched the raw paths keys, so the standard
// OpenAPI shape produced an empty graph with every
// consumer falsely unresolved. Path-item $refs were
// likewise unresolved here.
func TestReview20261228ServerPrefixAndPathItemRef(t *testing.T) {
	paths := func() map[string]any {
		return map[string]any{
			"/posts": map[string]any{
				"post": map[string]any{"responses": reviewResponses()},
			},
			"/posts/{postId}": map[string]any{
				"get": map[string]any{"responses": reviewResponses()},
			},
		}
	}
	for name, spec := range map[string]map[string]any{
		"servers": {
			"openapi": "3.0.0",
			"servers": []any{map[string]any{
				"url": "https://api.example.test/api/v1"}},
			"paths": paths(),
		},
		"basePath": {
			"swagger": "2.0", "basePath": "/api",
			"paths": paths(),
		},
		"pathItemRef": {
			"openapi": "3.0.0",
			"paths": map[string]any{
				"/posts": map[string]any{
					"$ref": "#/components/pathItems/Posts"},
				"/posts/{postId}": map[string]any{
					"get": map[string]any{"responses": reviewResponses()}},
			},
			"components": map[string]any{
				"pathItems": map[string]any{
					"Posts": map[string]any{
						"post": map[string]any{
							"responses": reviewResponses()}},
				},
			},
		},
	} {
		graph := BuildDependencyGraph(spec)
		if len(graph.Edges) != 1 || len(graph.Unresolved) != 0 {
			t.Fatalf("%s: want 1 edge, 0 unresolved, got %+v",
				name, graph)
		}
	}
}

// Wave K (2026-12-28): a bare {id} parent blocked a
// nested-create producer from feeding the named child
// parameter, though renaming the parent {postId}
// produced the edge. The required parent id is not
// the produced commentId.
func TestReview20261228BareParentNestedCreate(t *testing.T) {
	commentResponses := map[string]any{
		"201": map[string]any{
			"content": map[string]any{
				"application/json": map[string]any{
					"schema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"commentId": map[string]any{"type": "integer"},
						},
					},
				},
			},
		},
	}
	spec := map[string]any{
		"openapi": "3.0.0",
		"paths": map[string]any{
			"/posts/{id}/comments": map[string]any{
				"post": map[string]any{"responses": commentResponses},
			},
			"/posts/{id}/comments/{commentId}": map[string]any{
				"get": map[string]any{"responses": commentResponses},
			},
		},
	}
	graph := BuildDependencyGraph(spec)
	found := false
	for _, edge := range graph.Edges {
		if edge.IDField == "commentId" {
			found = true
		}
	}
	if !found {
		t.Fatalf("bare parent must not block nested create: %+v", graph)
	}
}
