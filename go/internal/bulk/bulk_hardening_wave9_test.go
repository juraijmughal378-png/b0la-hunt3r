package bulk

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave9 hardening, 2026-12-20: spec-spelling tolerance
// (method-key case, padded path keys, escaped $ref names,
// padded 207), typeless array/object schemas, mass/multi
// verb compounds, trailing-slash siblings, idList names,
// _id carriers, and batch-size value shapes.

func TestWave9MethodAndPathSpelling(t *testing.T) {
	for _, method := range []string{"post", "Post", "POST"} {
		spec := hardeningBulkSpec(t, "/api/docs/batch", method, hardeningIDsSchema, "")
		if ops := Analyze(spec, nil); len(ops) != 1 {
			t.Fatalf("method key %q: got %d ops, want 1", method, len(ops))
		}
	}
	spec := hardeningBulkSpec(t, " /api/docs/batch ", "post", hardeningIDsSchema, "")
	if ops := Analyze(spec, nil); len(ops) != 1 {
		t.Fatalf("padded path key: got %d ops, want 1", len(ops))
	}
}

func TestWave9EscapedRefNames(t *testing.T) {
	for ref, name := range map[string]string{
		"Doc~1Ids":  "Doc/Ids",
		"Doc~0Ids":  "Doc~Ids",
		"Doc%20Ids": "Doc Ids",
	} {
		spec := hardeningBulkSpec(t, "/api/docs/batch", "post",
			`{"$ref":"#/components/schemas/`+ref+`"}`, "")
		spec["components"] = map[string]any{"schemas": map[string]any{
			name: parseSpec(t, hardeningIDsSchema)}}
		if ops := Analyze(spec, nil); len(ops) != 1 {
			t.Fatalf("ref %q -> %q: got %d ops, want 1", ref, name, len(ops))
		}
	}
}

func TestWave9TypelessSchemas(t *testing.T) {
	cases := map[string]string{
		"bare typeless array": `{"items":{"type":"integer"}}`,
		"ids typeless array":  `{"type":"object","properties":{"ids":{"items":{"type":"string"}}}}`,
		"typeless id objects": `{"type":"array","items":{"properties":{"id":{"type":"integer"}}}}`,
		"_id objects":         `{"type":"array","items":{"type":"object","properties":{"_id":{"type":"string"}}}}`,
		"idList property":     `{"type":"object","properties":{"idList":{"type":"array","items":{"type":"integer"}}}}`,
		"userIdList property": `{"type":"object","properties":{"userIdList":{"type":"array","items":{"type":"integer"}}}}`,
	}
	for name, schema := range cases {
		spec := hardeningBulkSpec(t, "/api/docs/batch", "post", schema, "")
		if ops := Analyze(spec, nil); len(ops) != 1 {
			t.Fatalf("%s: got %d ops, want 1", name, len(ops))
		}
	}
	// A typeless schema with properties is an object, not
	// an array, even when it also carries items.
	spec := hardeningBulkSpec(t, "/api/docs/batch", "post",
		`{"items":{"type":"integer"},"properties":{"name":{"type":"string"}}}`, "")
	if ops := Analyze(spec, nil); len(ops) != 0 {
		t.Fatalf("typeless object+items: got %d ops, want 0", len(ops))
	}
}

func TestWave9VerbCompoundsAndSiblingSlash(t *testing.T) {
	for _, path := range []string{
		"/api/docs/mass-delete", "/api/docs/multiDelete",
		"/api/docs/deleteMass", "/api/docs/multi-delete",
	} {
		spec := hardeningBulkSpec(t, path, "post", hardeningIDsSchema, "/api/docs/{id}")
		ops := Analyze(spec, nil)
		if len(ops) != 1 || ops[0].Sibling == nil {
			t.Fatalf("%s: ops=%+v, want sibling found", path, ops)
		}
	}
	// Lookalike collections keep their segment.
	for path, want := range map[string]string{
		"/api/multimedia/batch": "/api/multimedia",
		"/api/massive/batch":    "/api/massive",
	} {
		if got := collectionPrefix(path); got != want {
			t.Fatalf("collectionPrefix(%q) = %q, want %q", path, got, want)
		}
	}
	spec := hardeningBulkSpec(t, "/api/docs/batch", "post", hardeningIDsSchema, "/api/docs/{id}/")
	if ops := Analyze(spec, nil); len(ops) != 1 || ops[0].Sibling == nil {
		t.Fatalf("trailing-slash sibling: ops=%+v", ops)
	}
}

func TestWave9StrongestSiblingWins(t *testing.T) {
	ops := []models.Operation{
		{Method: "GET", Path: "/api/docs/{id}"},
		{Method: "GET", Path: "/api/docs/{slug}"},
	}
	rank := func(op models.Operation) int {
		if strings.Contains(op.Path, "slug") {
			return 3
		}
		return 1
	}
	sib := findSibling(ops, models.Operation{Method: "POST", Path: "/api/docs/batch"}, rank)
	if sib == nil || sib.Path != "/api/docs/{slug}" {
		t.Fatalf("sibling = %+v, want strongest-auth {slug}", sib)
	}
}

func TestWave9Padded207AndSchemeWhitespace(t *testing.T) {
	spec := parseSpec(t, `{"openapi":"3.0.0","info":{"title":"t","version":"1"},
	 "paths":{
	  "/api/docs/batch":{"post":{"security":[{" bearerAuth ":[]}],
	    "requestBody":{"content":{"application/json":{"schema":`+hardeningIDsSchema+`}}},
	    "responses":{"207 ":{"description":"m"}}}},
	  "/api/docs/{id}":{"get":{"security":[{"bearerAuth":[]}],
	    "responses":{"200":{"description":"ok"}}}}},
	 "components":{"securitySchemes":{"bearerAuth":{"type":"http","scheme":"bearer"}}}}`)
	ops := Analyze(spec, nil)
	if len(ops) != 1 || !ops[0].Declared207 {
		t.Fatalf("padded 207: ops=%+v", ops)
	}
	if ops[0].AuthVerdict != AuthMatches {
		t.Fatalf("scheme whitespace auth = %s, want %s", ops[0].AuthVerdict, AuthMatches)
	}
}

func TestWave9BatchSizeValueShapes(t *testing.T) {
	cases := map[string]int{
		"\ufeff{\"ids\":[1,2,3]}":                   3, // BOM body
		`{"items":[{"id":null},{"id":null}]}`:       0,
		`{"items":[{"id":{"x":1}},{"id":{"x":2}}]}`: 0,
		`{"ids":["","",""]}`:                        0,
		`{"items":[{"_id":1},{"_id":2},{"_id":3}]}`: 3,
		`{"items":[{"id":""},{"id":"a"}]}`:          0,
		`{"idList":[1,2,3,4]}`:                      4,
	}
	for body, want := range cases {
		if got := batchSize(body); got != want {
			t.Fatalf("batchSize(%q) = %d, want %d", body, got, want)
		}
	}
}

func TestWave9DetailHandBuiltSibling(t *testing.T) {
	op := BulkOp{
		Operation:   models.Operation{Method: "POST", Path: "/api/docs/batch"},
		Shape:       ShapeIDsProperty,
		ItemKind:    ItemIDScalars,
		Sibling:     &models.Operation{Method: "GET", Path: "/api/docs/{id}"},
		AuthVerdict: AuthNoSibling,
		Visibility:  VisibilityUnexercised,
	}
	if d := op.Detail(); strings.Contains(d, "no single-item sibling exists") {
		t.Fatalf("Detail contradicts Sibling: %q", d)
	}
}
