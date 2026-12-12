package bulk

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were requestBodySchema's
// non-JSON media fallback, bulkShapeOf's items-less
// array, batchSize's empty and malformed bodies,
// idArrayLen's empty/mixed/non-object/no-id cases,
// idString's float and non-scalar rejects, the
// coversSchemes auth-weaker case, and the sort's
// method tiebreak.
func TestRequestBodySchemaNonJSONMedia(t *testing.T) {
	spec := parseSpec(t, `{
	  "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
	  "paths": {"/api/items/bulk": {
	    "post": {"requestBody": {"content": {"application/x-www-form-urlencoded": {"schema": {"type": "array", "items": {"type": "integer"}}}}},
	      "responses": {"200": {"description": "ok"}}}
	  }},
	  "components": {"securitySchemes": {}}}`)
	ops := Analyze(spec, nil)
	if len(ops) != 1 || ops[0].Shape != ShapeArrayBody {
		t.Fatalf("ops = %+v, want one array-body bulk op", ops)
	}
}

func TestBulkShapeOfArrayWithoutItems(t *testing.T) {
	spec := map[string]any{}
	if _, _, ok := bulkShapeOf(map[string]any{"type": "array"}, spec); ok {
		t.Fatalf("array without items must not be bulk")
	}
}

func TestBatchSizeEdges(t *testing.T) {
	if got := batchSize(""); got != 0 {
		t.Fatalf("empty body = %d", got)
	}
	if got := batchSize("{bad json"); got != 0 {
		t.Fatalf("malformed body = %d", got)
	}
	if got := batchSize(`{"ids": []}`); got != 0 {
		t.Fatalf("empty ids = %d", got)
	}
	if got := batchSize(`{"ids": [1, 2, 3]}`); got != 3 {
		t.Fatalf("ids = %d, want 3", got)
	}
}

func TestIDArrayLenEdges(t *testing.T) {
	if got := idArrayLen([]any{}, "ids"); got != 0 {
		t.Fatalf("empty = %d", got)
	}
	// Mixed scalars under an ids key: one element is
	// not an ID string/integer.
	if got := idArrayLen([]any{"a", true}, "ids"); got != 0 {
		t.Fatalf("mixed ids = %d", got)
	}
	// Non-object under a non-ids key.
	if got := idArrayLen([]any{"a"}, "other"); got != 0 {
		t.Fatalf("scalar under other = %d", got)
	}
	// Object without an id field under a non-ids key.
	parsed, err := jsonx.Parse([]byte(`[{"title": "a"}]`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := idArrayLen(parsed.([]any), "other"); got != 0 {
		t.Fatalf("object without id = %d", got)
	}
}

func TestIDStringRejects(t *testing.T) {
	if _, ok := idString(1.5); ok {
		t.Fatalf("float64 must be rejected")
	}
	if _, ok := idString(true); ok {
		t.Fatalf("bool must be rejected")
	}
	if _, ok := idString(json.Number("1.5")); ok {
		t.Fatalf("float json.Number must be rejected")
	}
	if s, ok := idString(json.Number("42")); !ok || s != "42" {
		t.Fatalf("integer json.Number = %q, %v", s, ok)
	}
	if s, ok := idString("abc"); !ok || s != "abc" {
		t.Fatalf("string = %q, %v", s, ok)
	}
}

func TestAuthWeakerBySchemes(t *testing.T) {
	// Same auth rank (both secured) but the bulk op's
	// schemes do not cover the sibling's: weaker.
	spec := parseSpec(t, `{
	  "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
	  "paths": {
	    "/api/documents/batch": {
	      "post": {"security": [{"bearerAuth": []}],
	        "requestBody": {"content": {"application/json": {"schema": {"type": "array", "items": {"type": "integer"}}}}},
	        "responses": {"200": {"description": "ok"}}}
	    },
	    "/api/documents/{id}": {
	      "get": {"security": [{"bearerAuth": [], "apiKey": []}],
	        "responses": {"200": {"description": "ok"}}}
	    }
	  },
	  "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}, "apiKey": {"type": "apiKey", "in": "header", "name": "X-Api-Key"}}}}`)
	ops := Analyze(spec, nil)
	if len(ops) != 1 || ops[0].AuthVerdict != AuthWeaker {
		t.Fatalf("ops = %+v, want one op with auth_weaker_than_single", ops)
	}
}

func TestSortMethodTiebreak(t *testing.T) {
	spec := parseSpec(t, `{
	  "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
	  "paths": {"/api/items/bulk": {
	    "put": {"requestBody": {"content": {"application/json": {"schema": {"type": "array", "items": {"type": "integer"}}}}},
	      "responses": {"200": {"description": "ok"}}},
	    "post": {"requestBody": {"content": {"application/json": {"schema": {"type": "array", "items": {"type": "integer"}}}}},
	      "responses": {"200": {"description": "ok"}}}
	  }},
	  "components": {"securitySchemes": {}}}`)
	ops := Analyze(spec, nil)
	if len(ops) != 2 {
		t.Fatalf("ops = %d, want 2", len(ops))
	}
	// Same path: method order decides.
	if ops[0].Operation.Method != "POST" || ops[1].Operation.Method != "PUT" {
		t.Fatalf("order = %s, %s", ops[0].Operation.Method, ops[1].Operation.Method)
	}
}

// Coverage hardening (2026-12-12 extra): requestBody
// schema resolution edges — non-JSON media fallback and
// media without schema.
func TestRequestBodySchemaEdges(t *testing.T) {
	spec := map[string]any{}
	op := map[string]any{"requestBody": map[string]any{
		"content": map[string]any{
			"text/plain": map[string]any{
				"schema": map[string]any{"type": "array"},
			},
		},
	}}
	if got := requestBodySchema(op, spec); got == nil || got["type"] != "array" {
		t.Fatalf("non-JSON media schema = %v", got)
	}
	op = map[string]any{"requestBody": map[string]any{
		"content": map[string]any{
			"application/json": map[string]any{},
		},
	}}
	if got := requestBodySchema(op, spec); got != nil {
		t.Fatalf("schema-less media = %v", got)
	}
}
