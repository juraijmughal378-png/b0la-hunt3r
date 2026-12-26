package depgraph

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: disguised field/envelope spellings
// must not hide a producer; secret-shaped segments must
// not print in the returned graph.

func reviewSpec(paths map[string]any) map[string]any {
	return map[string]any{"openapi": "3.0.1", "paths": paths}
}

func reviewOp(schema map[string]any) map[string]any {
	return map[string]any{"responses": map[string]any{
		"200": map[string]any{"content": map[string]any{
			"application/json": map[string]any{"schema": schema}}}}}
}

func reviewProps(pairs ...string) map[string]any {
	m := map[string]any{}
	for i := 0; i < len(pairs); i += 2 {
		m[pairs[i]] = map[string]any{"type": pairs[i+1]}
	}
	return map[string]any{"type": "object", "properties": m}
}

func TestReviewDisguisedProducerField(t *testing.T) {
	for _, field := range []string{"𝐩𝐨𝐬𝐭𝐈𝐝", "postÍd", "ⓟostId", "ᴘostId"} {
		s := reviewSpec(map[string]any{
			"/api/posts": map[string]any{
				"post": reviewOp(reviewProps(field, "string"))},
			"/api/posts/{postId}": map[string]any{
				"get": reviewOp(reviewProps("id", "string"))},
		})
		g := BuildDependencyGraph(s)
		if len(g.Edges) != 1 || len(g.Unresolved) != 0 {
			t.Errorf("field %q: edges=%+v unresolved=%+v, want 1 edge", field, g.Edges, g.Unresolved)
		}
	}
	// Math-bold envelope name still wraps the object.
	s := reviewSpec(map[string]any{
		"/api/posts": map[string]any{
			"post": reviewOp(map[string]any{"type": "object", "properties": map[string]any{
				"𝐝𝐚𝐭𝐚": reviewProps("id", "string")}})},
		"/api/posts/{postId}": map[string]any{
			"get": reviewOp(reviewProps("id", "string"))},
	})
	if g := BuildDependencyGraph(s); len(g.Edges) != 1 {
		t.Errorf("math envelope: edges=%+v, want 1", g.Edges)
	}
	// Positive control: plain producer still edges, and a
	// non-id field still manufactures nothing.
	s = reviewSpec(map[string]any{
		"/api/posts":          map[string]any{"post": reviewOp(reviewProps("valid", "string"))},
		"/api/posts/{postId}": map[string]any{"get": reviewOp(reviewProps("id", "string"))},
	})
	if g := BuildDependencyGraph(s); len(g.Edges) != 0 || len(g.Unresolved) != 1 {
		t.Errorf("non-id control: %+v", g)
	}
}

func TestReviewSecretSegmentRedacted(t *testing.T) {
	for _, seg := range []string{"whsec_abc123secret", "npm_abc123secret", "alice@localhost", "password=hunter2secret"} {
		s := reviewSpec(map[string]any{
			"/api/" + seg + "/{postId}": map[string]any{
				"get": reviewOp(reviewProps("id", "string"))},
		})
		g := BuildDependencyGraph(s)
		if len(g.Unresolved) != 1 {
			t.Fatalf("seg %q: unresolved=%+v", seg, g.Unresolved)
		}
		if strings.Contains(g.Unresolved[0].Path, seg) {
			t.Errorf("seg %q leaked in path %q", seg, g.Unresolved[0].Path)
		}
	}
	// Secret-shaped operationId never prints.
	op := displayOperation(models.Operation{Method: "GET", Path: "/api/posts", OperationID: "whsec_abc123secret"})
	if strings.Contains(op.OperationID, "whsec_") {
		t.Errorf("operationId leaked: %q", op.OperationID)
	}
	// Positive control: ordinary route unchanged.
	op = displayOperation(models.Operation{Method: "GET", Path: "/api/posts/{postId}", OperationID: "getPost"})
	if op.Path != "/api/posts/{postId}" || op.OperationID != "getPost" {
		t.Errorf("control mangled: %+v", op)
	}
}
