package exposure

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were ResponseSchema's missing
// operation, resolve's cycle guard and missing target,
// DeclaredFieldPairs' nil node, oneOf/anyOf branches
// and array walk, the findings sort tiebreaks, and
// addFinding's identity dedup.
func TestResponseSchemaMissingOperation(t *testing.T) {
	spec := map[string]any{
		"paths": map[string]any{
			"/api/users": map[string]any{
				"get": map[string]any{
					"responses": map[string]any{
						"200": map[string]any{
							"content": map[string]any{
								"application/json": map[string]any{
									"schema": map[string]any{"type": "object", "title": "exact"},
								},
							},
						},
						"2xx": map[string]any{
							"content": map[string]any{
								"application/json": map[string]any{
									"schema": map[string]any{"type": "object", "title": "fallback"},
								},
							},
						},
					},
				},
			},
		},
	}
	// POST has no entry in the spec: no schema.
	if got := ResponseSchema(spec, models.Operation{Method: "POST", Path: "/api/users"}, 200); got != nil {
		t.Fatalf("missing method = %v, want nil", got)
	}
	// Exact status wins over the fallback.
	if got := ResponseSchema(spec, models.Operation{Method: "GET", Path: "/api/users"}, 200); got["title"] != "exact" {
		t.Fatalf("exact status = %v, want the 200 schema", got)
	}
	// 2xx fallback: a 201 with no exact entry.
	if got := ResponseSchema(spec, models.Operation{Method: "GET", Path: "/api/users"}, 201); got["title"] != "fallback" {
		t.Fatalf("2xx fallback = %v, want the 2xx schema", got)
	}
	// Unknown path: no schema.
	if got := ResponseSchema(spec, models.Operation{Method: "GET", Path: "/api/nope"}, 200); got != nil {
		t.Fatalf("unknown path = %v, want nil", got)
	}
}

func TestResolveCycleAndMissing(t *testing.T) {
	components := map[string]any{
		"A": map[string]any{"$ref": "#/components/schemas/B"},
		"B": map[string]any{"$ref": "#/components/schemas/A"},
	}
	// A cycle must terminate (empty map), not loop.
	if got := resolve(map[string]any{"$ref": "#/components/schemas/A"}, components, map[string]bool{}); len(got) != 0 {
		t.Fatalf("cycle = %v, want empty", got)
	}
	// A missing target resolves to empty, not nil-panic.
	if got := resolve(map[string]any{"$ref": "#/components/schemas/Nope"}, components, map[string]bool{}); len(got) != 0 {
		t.Fatalf("missing target = %v, want empty", got)
	}
	// A non-local ref passes through as-is.
	schema := map[string]any{"$ref": "https://example.test/other.json"}
	if got := resolve(schema, components, map[string]bool{}); got["$ref"] != "https://example.test/other.json" {
		t.Fatalf("external ref = %v", got)
	}
}

func TestDeclaredFieldPairsBranches(t *testing.T) {
	// Nil schema: no pairs, no panic.
	if got := DeclaredFieldPairs(nil, nil); len(got) != 0 {
		t.Fatalf("nil schema = %v", got)
	}
	// oneOf union: a field declared by any branch counts.
	schema := map[string]any{
		"oneOf": []any{
			map[string]any{"properties": map[string]any{"a": map[string]any{"type": "string"}}},
			"not a map",
			map[string]any{"properties": map[string]any{"b": map[string]any{"type": "string"}}},
		},
	}
	pairs := DeclaredFieldPairs(schema, nil)
	if !pairs[FieldPair{"", "a"}] || !pairs[FieldPair{"", "b"}] {
		t.Fatalf("oneOf pairs = %v", pairs)
	}
	// anyOf the same way.
	schema = map[string]any{
		"anyOf": []any{
			map[string]any{"properties": map[string]any{"c": map[string]any{"type": "string"}}},
		},
	}
	if pairs := DeclaredFieldPairs(schema, nil); !pairs[FieldPair{"", "c"}] {
		t.Fatalf("anyOf pairs = %v", pairs)
	}
	// Array schema with a nested path: items' fields
	// land under "[*]".
	schema = map[string]any{
		"type": "array",
		"items": map[string]any{
			"properties": map[string]any{"id": map[string]any{"type": "integer"}},
		},
	}
	if pairs := DeclaredFieldPairs(schema, nil); !pairs[FieldPair{"[*]", "id"}] {
		t.Fatalf("array pairs = %v", pairs)
	}
	// Array under a named field: path joins.
	schema = map[string]any{
		"properties": map[string]any{
			"users": map[string]any{
				"type":  "array",
				"items": map[string]any{"properties": map[string]any{"email": map[string]any{"type": "string"}}},
			},
		},
	}
	if pairs := DeclaredFieldPairs(schema, nil); !pairs[FieldPair{"users[*]", "email"}] {
		t.Fatalf("nested array pairs = %v", pairs)
	}
}

func TestAddFindingIdentityDedup(t *testing.T) {
	dedup := map[[3]string]*models.ExposureFinding{}
	ex := func(label string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: "GET", URL: "https://api.example.test/v1/users/1", Status: 200}
	}
	addFinding(dedup, ex("alice"), "GET /v1/users/{id}", "[*].email", "undeclared_field", nil)
	addFinding(dedup, ex("alice"), "GET /v1/users/{id}", "[*].email", "undeclared_field", nil)
	addFinding(dedup, ex("bob"), "GET /v1/users/{id}", "[*].email", "undeclared_field", nil)
	if len(dedup) != 1 {
		t.Fatalf("dedup = %d entries, want 1", len(dedup))
	}
	f := dedup[[3]string{"GET /v1/users/{id}", "[*].email", "undeclared_field"}]
	if f.Occurrences != 3 {
		t.Fatalf("occurrences = %d, want 3", f.Occurrences)
	}
	if len(f.Identities) != 2 || f.Identities[0] != "alice" || f.Identities[1] != "bob" {
		t.Fatalf("identities = %v, want [alice bob] sorted, alice once", f.Identities)
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were the findings sort's
// Operation and FieldPath tiebreaks: findings across
// two operations, and two fields on one operation.
func TestFindingsSortTiebreaks(t *testing.T) {
	spec := map[string]any{
		"openapi": "3.0.1",
		"info":    map[string]any{"title": "mini", "version": "1"},
		"paths": map[string]any{
			"/api/zebra": map[string]any{
				"get": map[string]any{
					"operationId": "zebra",
					"responses": map[string]any{
						"200": map[string]any{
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
					},
				},
			},
			"/api/alpha": map[string]any{
				"get": map[string]any{
					"operationId": "alpha",
					"responses": map[string]any{
						"200": map[string]any{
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
					},
				},
			},
		},
	}
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:8888/api/zebra", 200, `{"id": 1, "role": "admin"}`),
		exchange("alice", "GET", "http://127.0.0.1:8888/api/alpha", 200, `{"id": 1, "email": "a@b.c", "role": "admin"}`),
	}, spec)
	if len(report.Findings) != 3 {
		t.Fatalf("findings = %+v, want 3", report.Findings)
	}
	// Operation order first: /api/alpha findings
	// before /api/zebra. Within /api/alpha, field
	// order: email before role.
	if report.Findings[0].Operation != "GET /api/alpha" || report.Findings[0].FieldPath != "email" {
		t.Fatalf("first = %+v", report.Findings[0])
	}
	if report.Findings[1].Operation != "GET /api/alpha" || report.Findings[1].FieldPath != "role" {
		t.Fatalf("second = %+v", report.Findings[1])
	}
	if report.Findings[2].Operation != "GET /api/zebra" || report.Findings[2].FieldPath != "role" {
		t.Fatalf("third = %+v", report.Findings[2])
	}
}
