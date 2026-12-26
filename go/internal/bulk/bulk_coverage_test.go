package bulk

import (
	"testing"
)

// Coverage tests for the branches the main suite does
// not reach: request-body schema resolution, bulk shape
// variants, 207 declarations, operation lookup, auth
// ranking, scheme coverage, and collection prefixes.

func TestRequestBodySchemaShapes(t *testing.T) {
	spec := parseSpec(t, `{
		"components": {"schemas": {
			"ItemIds": {"type": "object", "properties": {"ids": {"type": "array", "items": {"type": "integer"}}}},
			"Alias": {"$ref": "#/components/schemas/ItemIds"},
			"Missing": {"$ref": "#/components/schemas/NoSuch"}
		}}
	}`)
	// No requestBody at all.
	if got := requestBodySchema(map[string]any{}, spec); got != nil {
		t.Fatalf("empty op: %+v", got)
	}
	// requestBody with no content.
	if got := requestBodySchema(map[string]any{"requestBody": map[string]any{}}, spec); got != nil {
		t.Fatalf("no content: %+v", got)
	}
	// Content with no schema.
	if got := requestBodySchema(map[string]any{"requestBody": map[string]any{
		"content": map[string]any{"application/json": map[string]any{}}}}, spec); got != nil {
		t.Fatalf("no schema: %+v", got)
	}
	// Non-JSON media falls back to the first entry.
	op := map[string]any{"requestBody": map[string]any{
		"content": map[string]any{"text/plain": map[string]any{
			"schema": map[string]any{"type": "object", "properties": map[string]any{
				"ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}}}}}}}
	if got := requestBodySchema(op, spec); got == nil || got["type"] != "object" {
		t.Fatalf("non-JSON fallback: %+v", got)
	}
	// A $ref chain resolves one level at a time.
	op = map[string]any{"requestBody": map[string]any{
		"content": map[string]any{"application/json": map[string]any{
			"schema": map[string]any{"$ref": "#/components/schemas/Alias"}}}}}
	if got := requestBodySchema(op, spec); got == nil || got["type"] != "object" {
		t.Fatalf("$ref chain: %+v", got)
	}
	// A $ref chain ending at a missing schema returns
	// the last schema it could reach (the unresolved
	// target), not the first link.
	op = map[string]any{"requestBody": map[string]any{
		"content": map[string]any{"application/json": map[string]any{
			"schema": map[string]any{"$ref": "#/components/schemas/Missing"}}}}}
	if got := requestBodySchema(op, spec); got == nil || got["$ref"] != "#/components/schemas/NoSuch" {
		t.Fatalf("missing $ref: %+v", got)
	}
	// Depth guard: a self-referencing schema stops.
	cyclic := map[string]any{"$ref": "#/components/schemas/Cyclic"}
	if got := resolveSchema(cyclic, map[string]any{}, 0); got["$ref"] != "#/components/schemas/Cyclic" {
		t.Fatalf("depth-0 guard: %+v", got)
	}
}

func TestItemKindOfShapes(t *testing.T) {
	spec := map[string]any{}
	if got := itemKindOf(map[string]any{"type": "integer"}, spec); got != ItemIDScalars {
		t.Fatalf("integer items: %q", got)
	}
	if got := itemKindOf(map[string]any{"type": "string"}, spec); got != ItemIDScalars {
		t.Fatalf("string items: %q", got)
	}
	if got := itemKindOf(map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}}}, spec); got != ItemIDObjects {
		t.Fatalf("object items with id: %q", got)
	}
	if got := itemKindOf(map[string]any{"type": "object", "properties": map[string]any{"name": map[string]any{"type": "string"}}}, spec); got != "" {
		t.Fatalf("object items without id: %q", got)
	}
	if got := itemKindOf(map[string]any{"type": "boolean"}, spec); got != "" {
		t.Fatalf("boolean items: %q", got)
	}
}

func TestBulkShapeOfVariants(t *testing.T) {
	spec := map[string]any{}
	if _, _, ok := bulkShapeOf(nil, spec); ok {
		t.Fatalf("nil schema is bulk")
	}
	// Array of integers.
	if shape, kind, ok := bulkShapeOf(map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, spec); !ok || shape != ShapeArrayBody || kind != ItemIDScalars {
		t.Fatalf("array body: %q %q %v", shape, kind, ok)
	}
	// Array with no items.
	if _, _, ok := bulkShapeOf(map[string]any{"type": "array"}, spec); ok {
		t.Fatalf("array without items is bulk")
	}
	// Array of plain data (no IDs).
	if _, _, ok := bulkShapeOf(map[string]any{"type": "array", "items": map[string]any{"type": "boolean"}}, spec); ok {
		t.Fatalf("array of booleans is bulk")
	}
	// Object with a *_ids property.
	if shape, kind, ok := bulkShapeOf(map[string]any{"type": "object", "properties": map[string]any{
		"user_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}}}, spec); !ok || shape != ShapeIDsProperty || kind != ItemIDScalars {
		t.Fatalf("ids property: %q %q %v", shape, kind, ok)
	}
	// ids property that is not an array is skipped.
	if _, _, ok := bulkShapeOf(map[string]any{"type": "object", "properties": map[string]any{
		"ids": map[string]any{"type": "string"}}}, spec); ok {
		t.Fatalf("non-array ids property is bulk")
	}
	// ids property of non-ID items is skipped.
	if _, _, ok := bulkShapeOf(map[string]any{"type": "object", "properties": map[string]any{
		"ids": map[string]any{"type": "array", "items": map[string]any{"type": "boolean"}}}}, spec); ok {
		t.Fatalf("non-ID ids property is bulk")
	}
	// Plain object with no ids property.
	if _, _, ok := bulkShapeOf(map[string]any{"type": "object", "properties": map[string]any{
		"name": map[string]any{"type": "string"}}}, spec); ok {
		t.Fatalf("plain object is bulk")
	}
}

func TestDeclares207AndOperationDetails(t *testing.T) {
	if !declares207(map[string]any{"responses": map[string]any{"207": map[string]any{}, "200": map[string]any{}}}) {
		t.Fatalf("207 missed")
	}
	if declares207(map[string]any{"responses": map[string]any{"200": map[string]any{}}}) {
		t.Fatalf("207 reported without one")
	}
	if declares207(map[string]any{}) {
		t.Fatalf("207 reported without responses")
	}
	spec := parseSpec(t, `{"paths": {"/api/documents/batch": {"post": {"requestBody": {"content": {"application/json": {"schema": {"type": "object"}}}}}}}}`)
	if got := operationDetails(spec, "POST", "/api/documents/batch"); got == nil {
		t.Fatalf("operation missed")
	}
	if got := operationDetails(spec, "GET", "/api/documents/batch"); got != nil {
		t.Fatalf("wrong method found: %+v", got)
	}
	if got := operationDetails(spec, "POST", "/api/nope"); got != nil {
		t.Fatalf("missing path found: %+v", got)
	}
	if got := operationDetails(map[string]any{}, "POST", "/api/documents/batch"); got != nil {
		t.Fatalf("empty spec found: %+v", got)
	}
}

func TestAuthRankAndCoversSchemes(t *testing.T) {
	if authRank("secured") != 3 || authRank("global") != 3 {
		t.Fatalf("protected rank wrong")
	}
	if authRank("public") != 1 {
		t.Fatalf("public rank wrong")
	}
	if authRank("undeclared") != 0 || authRank("other") != 0 {
		t.Fatalf("undeclared rank wrong")
	}
	if !coversSchemes([]string{"bearer", "apiKey"}, []string{"bearer"}) {
		t.Fatalf("subset not covered")
	}
	if coversSchemes([]string{"bearer"}, []string{"bearer", "apiKey"}) {
		t.Fatalf("missing scheme covered")
	}
	if !coversSchemes([]string{"bearer"}, []string{}) {
		t.Fatalf("empty sibling not covered")
	}
}

func TestCollectionPrefixShapes(t *testing.T) {
	cases := map[string]string{
		"/api/documents/batch": "/api/documents",
		"/api/documents/bulk":  "/api/documents",
		"/api/documents/{id}":  "/api/documents/{id}",
		"/api/documents":       "/api/documents",
		// "batch-jobs" contains "batch", so it is a verb
		// word and is dropped too.
		"/api/batch-jobs":          "/api",
		"/api/documents/multi":     "/api/documents",
		"/api/documents/batch/all": "/api/documents/batch/all",
	}
	for path, want := range cases {
		if got := collectionPrefix(path); got != want {
			t.Errorf("collectionPrefix(%q) = %q, want %q", path, got, want)
		}
	}
}
