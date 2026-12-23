package depgraph

import "testing"

// Lane P (2026-12-23): one producer field is one identifier. A
// bare `id` from POST /posts feeds postId or commentId, not
// both, so the nested consumer stays unresolved until a real
// comment producer exists.
func TestLanePSingleFieldDoesNotFeedTwoParams(t *testing.T) {
	g := BuildDependencyGraph(hardeningSpec(map[string]any{
		"/posts": map[string]any{"post": hardeningOp("201", hardeningProps("id"))},
		"/posts/{postId}/comments/{commentId}": map[string]any{
			"get": hardeningOp("200", hardeningProps("body")),
		},
	}))
	if len(g.Edges) != 1 {
		t.Fatalf("edges=%+v, want the one real edge", g.Edges)
	}
	if len(g.Unresolved) != 1 ||
		g.Unresolved[0].Path != "/posts/{postId}/comments/{commentId}" {
		t.Fatalf("unresolved=%+v, want the nested consumer (one field, two params)",
			g.Unresolved)
	}
}

// Assignment is a matching, not greedy: fields {id, postId}
// feed {postId, commentId} (postId<-postId, commentId<-id)
// even though a greedy pass in parameter order could spend
// the bare id on postId first.
func TestLanePFieldAssignmentIsMatchingNotGreedy(t *testing.T) {
	g := BuildDependencyGraph(hardeningSpec(map[string]any{
		"/posts": map[string]any{
			"post": hardeningOp("201", hardeningProps("id", "postId")),
		},
		"/posts/{postId}/comments/{commentId}": map[string]any{
			"get": hardeningOp("200", hardeningProps("body")),
		},
	}))
	if len(g.Unresolved) != 0 || len(g.Edges) != 1 {
		t.Fatalf("edges=%+v unresolved=%+v, want 1 edge, none unresolved",
			g.Edges, g.Unresolved)
	}
	// Two distinct named fields likewise resolve it.
	g = BuildDependencyGraph(hardeningSpec(map[string]any{
		"/posts": map[string]any{
			"post": hardeningOp("201", hardeningProps("postId", "commentId")),
		},
		"/posts/{postId}/comments/{commentId}": map[string]any{
			"get": hardeningOp("200", hardeningProps("body")),
		},
	}))
	if len(g.Unresolved) != 0 {
		t.Fatalf("unresolved=%+v, want none (distinct fields)", g.Unresolved)
	}
}

// A doubled brace is a literal segment (coverage matches it
// only as itself), not a parameter: the graph must not invent
// a consumer for it. A genuine embedded parameter still is one.
func TestLanePDoubledBraceIsNotAParameter(t *testing.T) {
	g := BuildDependencyGraph(hardeningSpec(map[string]any{
		"/posts":            map[string]any{"post": hardeningOp("201", hardeningProps("id"))},
		"/posts/{{postId}}": map[string]any{"get": hardeningOp("200", hardeningProps("t"))},
		"/posts/{postId}.json": map[string]any{
			"get": hardeningOp("200", hardeningProps("t")),
		},
	}))
	for _, e := range g.Edges {
		if e.Consumer.Path == "/posts/{{postId}}" {
			t.Fatalf("doubled-brace consumer fabricated an edge: %+v", e)
		}
	}
	for _, op := range g.Unresolved {
		if op.Path == "/posts/{{postId}}" {
			t.Fatalf("doubled-brace path listed unresolved: %+v", g.Unresolved)
		}
	}
	found := false
	for _, e := range g.Edges {
		if e.Consumer.Path == "/posts/{postId}.json" {
			found = true
		}
	}
	if !found {
		t.Fatalf("edges=%+v, want the embedded-parameter consumer fed", g.Edges)
	}
}
