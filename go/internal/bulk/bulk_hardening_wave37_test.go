package bulk

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave37 reviewer second pass (2026-12-20): gaps the first
// hardening waves left — ids arrays of id-objects measured
// as zero, padded method keys dropped, folded-path auth
// lending, NUL-forged scheme/scope composites, malformed
// sibling segments, and unbounded Detail rendering.

func TestWave37IDsArrayOfIDObjectsCounts(t *testing.T) {
	if got := batchSize(`{"ids":[{"id":1},{"id":2},{"id":3}]}`); got != 3 {
		t.Fatalf("ids of id-objects = %d, want 3", got)
	}
	if got := batchSize(`{"document_ids":[{"_id":"a"},{"_id":"b"}]}`); got != 2 {
		t.Fatalf("document_ids of _id-objects = %d, want 2", got)
	}
	// Mixed scalars and objects is neither shape.
	if got := batchSize(`{"ids":[1,{"id":2}]}`); got != 0 {
		t.Fatalf("mixed ids = %d, want 0", got)
	}
	// Padding and repeated BOMs in front of recorded JSON.
	if got := batchSize(" \ufeff\ufeff {\"ids\":[1,2]}"); got != 2 {
		t.Fatalf("padded/BOM body = %d, want 2", got)
	}
}

func TestWave37PaddedMethodKeyNotDropped(t *testing.T) {
	spec := parseSpec(t, `{"paths":{
		"/api/docs/batch":{" post ":{"security":[],
			"requestBody":{"content":{"application/json":{"schema":
				{"type":"array","items":{"type":"integer"}}}}}}},
		"/api/docs/{id}":{"get":{"security":[{"oauth":[]}]}}
	}}`)
	ops := Analyze(spec, nil)
	if len(ops) != 1 || ops[0].AuthVerdict != AuthWeaker {
		t.Fatalf("padded method bulk op = %+v, want one weaker op", ops)
	}
}

func TestWave37ConcreteSegmentAuthNotLent(t *testing.T) {
	// /api/123/batch folds to /api/{id}/batch in a
	// path-keyed inventory; the bulk op's malformed
	// security must fall back on its own declaration
	// (undeclared) against the sibling's secured one.
	spec := parseSpec(t, `{"paths":{
		"/api/123/batch":{"post":{"security":"bogus",
			"requestBody":{"content":{"application/json":{"schema":
				{"type":"array","items":{"type":"integer"}}}}}}},
		"/api/123/{id}":{"get":{"security":[{"oauth":[]}]}}
	}}`)
	ops := Analyze(spec, nil)
	if len(ops) != 1 || ops[0].AuthVerdict != AuthWeaker {
		t.Fatalf("concrete-segment auth = %+v, want weaker", ops)
	}
}

func TestWave37SchemeScopeCompositeCannotBeForged(t *testing.T) {
	bulkAlts, ok := securityAlternatives(
		map[string]any{"security": []any{map[string]any{"a\x00b": []any{}}}},
		map[string]any{})
	if !ok {
		t.Fatal("bulk alternatives unreadable")
	}
	sibAlts, ok := securityAlternatives(
		map[string]any{"security": []any{map[string]any{"a": []any{"b"}}}},
		map[string]any{})
	if !ok {
		t.Fatal("sibling alternatives unreadable")
	}
	if got := compareAlternatives(bulkAlts, sibAlts); got != AuthWeaker {
		t.Fatalf("forged composite verdict = %s, want weaker", got)
	}
}

func TestWave37ShapeTypeGuards(t *testing.T) {
	spec := map[string]any{}
	// A string schema carrying a stray properties map is
	// not an ids-property object.
	if _, _, ok := bulkShapeOf(map[string]any{
		"type": "string",
		"properties": map[string]any{"ids": map[string]any{
			"type": "array", "items": map[string]any{"type": "integer"}}},
	}, spec); ok {
		t.Fatal("string-typed schema with ids property flagged bulk")
	}
	// An object-typed id field identifies nothing.
	if _, _, ok := bulkShapeOf(map[string]any{
		"type": "array",
		"items": map[string]any{"type": "object", "properties": map[string]any{
			"id": map[string]any{"type": "object"}}},
	}, spec); ok {
		t.Fatal("object-typed id field flagged id-objects")
	}
	// Number items are loosely declared numeric IDs.
	if _, kind, ok := bulkShapeOf(map[string]any{
		"type": "array", "items": map[string]any{"type": "number"},
	}, spec); !ok || kind != ItemIDScalars {
		t.Fatalf("number items = %q/%v, want id-scalars", kind, ok)
	}
	for _, name := range []string{"idsList", "userIdsList", "id_array", "document_ids_array", "userIdArray"} {
		if !isIDsName(name) {
			t.Fatalf("isIDsName(%q) = false", name)
		}
	}
}

func TestWave37SiblingShapes(t *testing.T) {
	body := `"requestBody":{"content":{"application/json":{"schema":{"type":"array","items":{"type":"integer"}}}}}`
	// Bulk on the detail path itself: same-path GET is
	// the single-item sibling.
	spec := parseSpec(t, `{"paths":{"/api/docs/{id}":{"post":{`+body+`,"security":[]},
		"get":{"security":[{"oauth":[]}]}}}}`)
	ops := Analyze(spec, nil)
	if len(ops) != 1 || ops[0].Sibling == nil || ops[0].AuthVerdict != AuthWeaker {
		t.Fatalf("detail-path bulk = %+v, want sibling + weaker", ops)
	}
	// Unclosed / empty parameter segments are not detail
	// routes; {id}.json still is.
	for path, wantSibling := range map[string]bool{
		"/api/docs/{id":       false,
		"/api/docs/{}":        false,
		"/api/docs/{id}.json": true,
	} {
		spec := parseSpec(t, `{"paths":{"/api/docs/batch":{"post":{`+body+`}},
			"`+path+`":{"get":{}}}}`)
		ops := Analyze(spec, nil)
		if len(ops) != 1 || (ops[0].Sibling != nil) != wantSibling {
			t.Fatalf("sibling %s = %+v, wantSibling=%v", path, ops, wantSibling)
		}
	}
}

func TestWave37DetailBounded(t *testing.T) {
	op := BulkOp{
		Operation:  models.Operation{Method: strings.Repeat("P", 5000), Path: "/" + strings.Repeat("a/", 2000)},
		Shape:      ShapeArrayBody,
		ItemKind:   ItemIDScalars,
		Visibility: VisibilityUnexercised,
	}
	detail := op.Detail()
	if len(detail) > 900 || strings.Contains(detail, strings.Repeat("P", 100)) {
		t.Fatalf("unbounded Detail (%d bytes): %.120q", len(detail), detail)
	}
}
