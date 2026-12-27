package specsecurity

// Lane L (2026-12-25): a scheme name whose definition is
// empty, mistyped, non-map or an unresolvable $ref is dangling,
// not "secured"; Swagger 2.0 securityDefinitions are real
// definitions; inventory paths carry the server/basePath
// prefix; optional alternatives list their schemes in any
// order; operation-level $ref carries its security.

import (
	"reflect"
	"testing"
)

func laneLSpecWithDef(def any) map[string]any {
	return map[string]any{
		"components": map[string]any{"securitySchemes": map[string]any{"auth": def}},
		"paths": map[string]any{"/x": map[string]any{"get": map[string]any{
			"security": []any{map[string]any{"auth": []any{}}},
		}}},
	}
}

func TestLaneL20261225InvalidSchemeDefinitionsAreDangling(t *testing.T) {
	for name, def := range map[string]any{
		"empty":      map[string]any{},
		"bogus type": map[string]any{"type": "banana"},
		"non-map":    "bearer",
		"broken ref": map[string]any{"$ref": "#/components/securitySchemes/nope"},
		"external":   map[string]any{"$ref": "other.yaml#/components/securitySchemes/auth"},
		"no type":    map[string]any{"scheme": "bearer"},
	} {
		if got := DanglingSchemeReferences(laneLSpecWithDef(def)); !reflect.DeepEqual(got, []string{"auth"}) {
			t.Errorf("%s: dangling=%v, want [auth]", name, got)
		}
	}
	// Cyclic alias pair defines nothing either.
	cyclic := laneLSpecWithDef(map[string]any{"$ref": "#/components/securitySchemes/other"})
	cyclic["components"].(map[string]any)["securitySchemes"].(map[string]any)["other"] =
		map[string]any{"$ref": "#/components/securitySchemes/auth"}
	if got := DanglingSchemeReferences(cyclic); !reflect.DeepEqual(got, []string{"auth"}) {
		t.Errorf("cyclic: dangling=%v, want [auth]", got)
	}
	for name, def := range map[string]any{
		"http":          map[string]any{"type": "http", "scheme": "bearer"},
		"apiKey":        map[string]any{"type": "apiKey", "in": "header", "name": "X-Api-Key"},
		"oauth2":        map[string]any{"type": "oauth2", "flows": map[string]any{"implicit": map[string]any{}}},
		"mutualTLS":     map[string]any{"type": "mutualTLS"},
		"openIdConnect": map[string]any{"type": "openIdConnect", "openIdConnectUrl": "https://lab.test/.well-known"},
	} {
		if got := DanglingSchemeReferences(laneLSpecWithDef(def)); len(got) != 0 {
			t.Errorf("%s: dangling=%v, want none", name, got)
		}
	}
	// A local alias to a real definition is defined.
	alias := laneLSpecWithDef(map[string]any{"$ref": "#/components/securitySchemes/real"})
	alias["components"].(map[string]any)["securitySchemes"].(map[string]any)["real"] =
		map[string]any{"type": "http", "scheme": "bearer"}
	if got := DanglingSchemeReferences(alias); len(got) != 0 {
		t.Errorf("alias: dangling=%v, want none", got)
	}
}

func TestLaneL20261225SwaggerSecurityDefinitions(t *testing.T) {
	spec := map[string]any{
		"swagger":  "2.0",
		"basePath": "/api",
		"securityDefinitions": map[string]any{
			"basicAuth": map[string]any{"type": "basic"},
			"keyAuth":   map[string]any{"type": "apiKey", "in": "header", "name": "X-Key"},
		},
		"paths": map[string]any{"/x": map[string]any{"get": map[string]any{
			"security": []any{map[string]any{"basicAuth": []any{}}},
		}}},
	}
	schemes := SecuritySchemes(spec)
	if schemes["basicAuth"] != "basic" || schemes["keyAuth"] != "apiKey header X-Key" {
		t.Fatalf("schemes=%v, want swagger definitions described", schemes)
	}
	if got := DanglingSchemeReferences(spec); len(got) != 0 {
		t.Fatalf("dangling=%v, want none for swagger definitions", got)
	}
	inv := SpecSecurityInventory(spec)
	if len(inv) != 1 || inv[0].Path != "/api/x" || inv[0].State != "secured" {
		t.Fatalf("inventory=%+v, want secured GET /api/x", inv)
	}
}

func TestLaneL20261225InventoryCarriesServerPrefix(t *testing.T) {
	spec := map[string]any{
		"servers": []any{
			map[string]any{"url": "https://lab.test/api"},
			map[string]any{"url": "https://other.test/v2"},
		},
		"paths": map[string]any{"/x": map[string]any{"get": map[string]any{}}},
	}
	inv := SpecSecurityInventory(spec)
	paths := map[string]bool{}
	for _, row := range inv {
		paths[row.Path] = true
	}
	if len(inv) != 2 || !paths["/api/x"] || !paths["/v2/x"] {
		t.Fatalf("inventory=%+v, want /api/x and /v2/x rows", inv)
	}
}

func TestLaneL20261225OptionalSchemesAnyOrderAndOperationRef(t *testing.T) {
	for _, sec := range []any{
		[]any{map[string]any{}, map[string]any{"auth": []any{}}},
		[]any{map[string]any{"auth": []any{}}, map[string]any{}},
	} {
		spec := map[string]any{"paths": map[string]any{
			"/x": map[string]any{"get": map[string]any{"security": sec}},
		}}
		inv := SpecSecurityInventory(spec)
		if len(inv) != 1 || inv[0].State != "optional" ||
			!reflect.DeepEqual(inv[0].Schemes, []string{"auth"}) {
			t.Fatalf("security=%v inventory=%+v, want optional [auth]", sec, inv)
		}
	}

	spec := map[string]any{
		"paths": map[string]any{"/x": map[string]any{
			"get": map[string]any{"$ref": "#/components/operations/Y"},
		}},
		"components": map[string]any{"operations": map[string]any{
			"Y": map[string]any{"security": []any{map[string]any{"ghost": []any{}}}},
		}},
	}
	inv := SpecSecurityInventory(spec)
	if len(inv) != 1 || inv[0].State != "secured" {
		t.Fatalf("operation-$ref inventory=%+v, want secured", inv)
	}
	if got := DanglingSchemeReferences(spec); !reflect.DeepEqual(got, []string{"ghost"}) {
		t.Fatalf("operation-$ref dangling=%v, want [ghost]", got)
	}
}
