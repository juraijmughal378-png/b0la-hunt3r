package depgraph

import "testing"

// Wave AQ third pass (2026-12-28): a nested producer's
// bare id is the nested object's identifier — POST
// /posts/{postId}/comments returning {id} produces a
// comment id, so it must not feed the sibling
// collection's {tagId}. The bare-id rule matched any
// named parameter under the shared /posts prefix,
// fabricating the edge and resolving the consumer.
func TestReview20261228cNestedBareIDNotSiblingCollection(t *testing.T) {
	ok := map[string]any{
		"200": map[string]any{"description": "ok"},
	}
	spec := map[string]any{
		"openapi": "3.0.0",
		"paths": map[string]any{
			"/posts/{postId}/comments": map[string]any{
				"post": map[string]any{"responses": reviewResponses()},
			},
			"/posts/{postId}/comments/{commentId}": map[string]any{
				"get": map[string]any{"responses": ok},
			},
			"/posts/{postId}/tags/{tagId}": map[string]any{
				"get": map[string]any{"responses": ok},
			},
		},
	}
	graph := BuildDependencyGraph(spec)
	commentEdge := false
	for _, edge := range graph.Edges {
		if edge.Consumer.Path == "/posts/{postId}/tags/{tagId}" {
			t.Fatalf("comment id must not feed tagId: %+v", graph)
		}
		if edge.Consumer.Path == "/posts/{postId}/comments/{commentId}" &&
			edge.IDField == "id" {
			commentEdge = true
		}
	}
	// Positive control: the nested producer still feeds
	// its own collection's parameter.
	if !commentEdge {
		t.Fatalf("nested producer must feed commentId: %+v", graph)
	}
	// Positive control: a non-nested producer's bare id
	// still feeds its collection's named parameter.
	root := map[string]any{
		"openapi": "3.0.0",
		"paths": map[string]any{
			"/posts": map[string]any{
				"post": map[string]any{"responses": reviewResponses()},
			},
			"/posts/{postId}": map[string]any{
				"get": map[string]any{"responses": ok},
			},
		},
	}
	if graph := BuildDependencyGraph(root); len(graph.Edges) != 1 ||
		len(graph.Unresolved) != 0 {
		t.Fatalf("root bare id must still feed postId: %+v", graph)
	}
}
