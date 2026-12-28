package bulk

import "testing"

// Wave K (2026-12-28): the recordings half counts
// {"items":[{"id":1},{"id":2}]} as a batch, but the
// spec half only recognised ids-named properties, so
// the same operation declared in a spec was never
// inventoried and its traffic never attributed.
func TestReview20261228ItemsIDObjectsSpecBulk(t *testing.T) {
	spec := parseSpec(t, `{
	  "openapi": "3.0.0",
	  "paths": {
	    "/api/docs/batch": {"post": {
	      "security": [],
	      "requestBody": {"content": {"application/json": {"schema":
	        {"type": "object", "properties": {"items":
	          {"type": "array", "items": {"type": "object",
	            "properties": {"id": {"type": "integer"}}}}}}}}},
	      "responses": {"200": {"description": "ok"}}}},
	    "/api/docs/{id}": {"get": {
	      "security": [{"bearerAuth": []}],
	      "responses": {"200": {"description": "ok"}}}}
	  },
	  "components": {"securitySchemes":
	    {"bearerAuth": {"type": "http", "scheme": "bearer"}}}
	}`)
	ops := Analyze(spec, nil)
	if len(ops) != 1 || ops[0].ItemKind != ItemIDObjects {
		t.Fatalf("items id-objects must inventory as bulk: %+v", ops)
	}
	// Positive control: an array of plain scalars under
	// a non-ids name is not a bulk shape.
	spec = parseSpec(t, `{
	  "openapi": "3.0.0",
	  "paths": {
	    "/api/docs/batch": {"post": {
	      "security": [],
	      "requestBody": {"content": {"application/json": {"schema":
	        {"type": "object", "properties": {"tags":
	          {"type": "array", "items": {"type": "string"}}}}}}},
	      "responses": {"200": {"description": "ok"}}}}
	  }
	}`)
	if ops := Analyze(spec, nil); len(ops) != 0 {
		t.Fatalf("scalar tags array must stay quiet: %+v", ops)
	}
}
