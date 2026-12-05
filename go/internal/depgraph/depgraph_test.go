package depgraph

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Mirrors tests/test_depgraph.py case for case. Synthetic specs
// only — no lab, no network.

func spec() map[string]any {
	responses := func(schema map[string]any) map[string]any {
		return map[string]any{
			"200": map[string]any{
				"content": map[string]any{
					"application/json": map[string]any{"schema": schema},
				},
			},
		}
	}
	props := func(pairs ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i < len(pairs); i += 2 {
			m[pairs[i].(string)] = map[string]any{"type": pairs[i+1].(string)}
		}
		return map[string]any{"type": "object", "properties": m}
	}
	return map[string]any{
		"openapi": "3.0.1",
		"info":    map[string]any{"title": "mini", "version": "1"},
		"paths": map[string]any{
			"/api/posts": map[string]any{
				"post": map[string]any{"responses": responses(props("id", "string", "title", "string"))},
			},
			"/api/posts/{postId}": map[string]any{
				"get": map[string]any{"responses": responses(props("id", "string"))},
			},
			"/api/vehicles": map[string]any{
				"get": map[string]any{"responses": responses(map[string]any{
					"type": "array",
					"items": map[string]any{
						"type":       "object",
						"properties": map[string]any{"uuid": map[string]any{"type": "string"}, "vin": map[string]any{"type": "string"}},
					},
				})},
			},
			"/api/vehicles/{vehicleId}/location": map[string]any{
				"get": map[string]any{"responses": responses(props("carId", "string"))},
			},
			"/api/orders": map[string]any{
				"post": map[string]any{"responses": responses(props("id", "integer", "message", "string"))},
			},
			"/api/orders/{order_id}": map[string]any{
				"get": map[string]any{"responses": responses(props("id", "integer"))},
				"put": map[string]any{"responses": responses(props("id", "integer"))},
			},
			"/api/orphans/{orphanId}": map[string]any{
				"get": map[string]any{"responses": responses(props("id", "string"))},
			},
			"/api/plain": map[string]any{
				"get": map[string]any{"responses": responses(props("message", "string"))},
			},
		},
	}
}

func TestProducerIDFields(t *testing.T) {
	s := spec()
	op := models.Operation{Method: "POST", Path: "/api/posts"}
	fields := ProducerIDFields(s, op)
	if len(fields) != 1 || !fields["id"] {
		t.Fatalf("fields = %v, want {id}", fields)
	}
	listOp := models.Operation{Method: "GET", Path: "/api/vehicles"}
	fields = ProducerIDFields(s, listOp)
	if len(fields) != 1 || !fields["uuid"] {
		t.Fatalf("fields = %v, want {uuid}", fields)
	}
	plainOp := models.Operation{Method: "GET", Path: "/api/plain"}
	if fields := ProducerIDFields(s, plainOp); len(fields) != 0 {
		t.Fatalf("fields = %v, want {}", fields)
	}
}

func TestEdgesForPostsOrdersVehicles(t *testing.T) {
	graph := BuildDependencyGraph(spec())
	byConsumer := map[[2]string][]models.DependencyEdge{}
	for _, edge := range graph.Edges {
		key := [2]string{edge.Consumer.Method, edge.Consumer.Path}
		byConsumer[key] = append(byConsumer[key], edge)
	}
	// POST /api/posts -> GET /api/posts/{postId} via the shared prefix.
	posts := byConsumer[[2]string{"GET", "/api/posts/{postId}"}]
	if len(posts) != 1 {
		t.Fatalf("posts edges = %v, want 1", posts)
	}
	if posts[0].Producer.Method != "POST" || posts[0].Producer.Path != "/api/posts" {
		t.Fatalf("producer = %v, want POST /api/posts", posts[0].Producer)
	}
	if posts[0].IDField != "id" {
		t.Fatalf("id_field = %q, want id", posts[0].IDField)
	}
	// POST /api/orders feeds both GET and PUT /api/orders/{order_id};
	// so does the PUT itself — an update returns the object with its id,
	// so a consumer can have several producers.
	getOrder := byConsumer[[2]string{"GET", "/api/orders/{order_id}"}]
	methods := map[string]bool{}
	for _, e := range getOrder {
		methods[e.Producer.Method] = true
		if e.IDField != "id" {
			t.Fatalf("id_field = %q, want id", e.IDField)
		}
	}
	if !methods["POST"] || !methods["PUT"] || len(methods) != 2 {
		t.Fatalf("GET order producers = %v, want {POST PUT}", methods)
	}
	putOrder := byConsumer[[2]string{"PUT", "/api/orders/{order_id}"}]
	methods = map[string]bool{}
	for _, e := range putOrder {
		methods[e.Producer.Method] = true
	}
	if !methods["POST"] || !methods["GET"] || len(methods) != 2 {
		t.Fatalf("PUT order producers = %v, want {POST GET}", methods)
	}
	// A GET list is a producer too: /api/vehicles -> .../location.
	vehicles := byConsumer[[2]string{"GET", "/api/vehicles/{vehicleId}/location"}]
	if len(vehicles) != 1 {
		t.Fatalf("vehicles edges = %v, want 1", vehicles)
	}
	if vehicles[0].Producer.Method != "GET" {
		t.Fatalf("producer method = %q, want GET", vehicles[0].Producer.Method)
	}
	if vehicles[0].IDField != "uuid" {
		t.Fatalf("id_field = %q, want uuid", vehicles[0].IDField)
	}
}

func TestUnresolvedConsumerHasNoProducer(t *testing.T) {
	graph := BuildDependencyGraph(spec())
	unresolved := map[[2]string]bool{}
	for _, op := range graph.Unresolved {
		unresolved[[2]string{op.Method, op.Path}] = true
	}
	if !unresolved[[2]string{"GET", "/api/orphans/{orphanId}"}] {
		t.Fatal("orphans consumer not in unresolved")
	}
	// Resolved consumers are not in the bucket.
	if unresolved[[2]string{"GET", "/api/posts/{postId}"}] {
		t.Fatal("posts consumer wrongly unresolved")
	}
	if unresolved[[2]string{"GET", "/api/orders/{order_id}"}] {
		t.Fatal("orders consumer wrongly unresolved")
	}
}

func TestNoSelfEdgesAndNoEdgesWithoutParams(t *testing.T) {
	graph := BuildDependencyGraph(spec())
	for _, edge := range graph.Edges {
		if edge.Producer == edge.Consumer {
			t.Fatalf("self edge: %+v", edge)
		}
		found := false
		for _, r := range edge.Consumer.Path {
			if r == '{' {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("edge without param: %+v", edge)
		}
	}
}
