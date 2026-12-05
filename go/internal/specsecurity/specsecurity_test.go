package specsecurity

import (
	"reflect"
	"testing"
)

// Mirrors tests/test_specsecurity.py case for case.

func spec() map[string]any {
	return map[string]any{
		"openapi": "3.0.0",
		"paths": map[string]any{
			"/things": map[string]any{
				"get":  map[string]any{"security": []any{map[string]any{"bearerAuth": []any{}}}},
				"post": map[string]any{},
			},
			"/things/{id}": map[string]any{
				"get":    map[string]any{},
				"delete": map[string]any{"security": []any{}},
			},
			"/admin": map[string]any{
				"get": map[string]any{"security": []any{map[string]any{"missingScheme": []any{}}}},
			},
		},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"bearerAuth": map[string]any{
					"type": "http", "scheme": "bearer", "bearerFormat": "JWT",
				},
				"apiKey": map[string]any{
					"type": "apiKey", "in": "header", "name": "X-Api-Key",
				},
			},
		},
	}
}

func specWithGlobal() map[string]any {
	return map[string]any{
		"openapi":  "3.0.0",
		"security": []any{map[string]any{"bearerAuth": []any{}}},
		"paths": map[string]any{
			"/a": map[string]any{"get": map[string]any{}},
			"/b": map[string]any{"get": map[string]any{"security": []any{}}},
		},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"bearerAuth": map[string]any{"type": "http", "scheme": "bearer"},
			},
		},
	}
}

func TestSecuritySchemesDescribesDefinitions(t *testing.T) {
	schemes := SecuritySchemes(spec())
	if schemes["bearerAuth"] != "http/bearer (JWT)" {
		t.Fatalf("bearerAuth = %q, want http/bearer (JWT)", schemes["bearerAuth"])
	}
	if schemes["apiKey"] != "apiKey header X-Api-Key" {
		t.Fatalf("apiKey = %q, want apiKey header X-Api-Key", schemes["apiKey"])
	}
}

func TestInventoryStatesWithoutGlobal(t *testing.T) {
	states := map[[2]string]string{}
	for _, item := range SpecSecurityInventory(spec()) {
		states[[2]string{item.Method, item.Path}] = item.State
	}
	want := map[[2]string]string{
		{"GET", "/things"}:         "secured",
		{"POST", "/things"}:        "undeclared",
		{"GET", "/things/{id}"}:    "undeclared",
		{"DELETE", "/things/{id}"}: "public",
		{"GET", "/admin"}:          "secured",
	}
	for key, state := range want {
		if states[key] != state {
			t.Fatalf("state %v = %q, want %q", key, states[key], state)
		}
	}
}

func TestInventorySchemesComeFromFirstAlternative(t *testing.T) {
	byOp := map[[2]string][]string{}
	for _, item := range SpecSecurityInventory(spec()) {
		byOp[[2]string{item.Method, item.Path}] = item.Schemes
	}
	if !reflect.DeepEqual(byOp[[2]string{"GET", "/things"}], []string{"bearerAuth"}) {
		t.Fatalf("schemes = %v, want [bearerAuth]", byOp[[2]string{"GET", "/things"}])
	}
}

func TestInventoryStatesWithGlobal(t *testing.T) {
	states := map[[2]string]string{}
	for _, item := range SpecSecurityInventory(specWithGlobal()) {
		states[[2]string{item.Method, item.Path}] = item.State
	}
	if states[[2]string{"GET", "/a"}] != "global" {
		t.Fatalf("state /a = %q, want global", states[[2]string{"GET", "/a"}])
	}
	if states[[2]string{"GET", "/b"}] != "public" {
		t.Fatalf("state /b = %q, want public", states[[2]string{"GET", "/b"}])
	}
}

func TestDanglingSchemeReferences(t *testing.T) {
	if got := DanglingSchemeReferences(spec()); !reflect.DeepEqual(got, []string{"missingScheme"}) {
		t.Fatalf("dangling = %v, want [missingScheme]", got)
	}
	if got := DanglingSchemeReferences(specWithGlobal()); len(got) != 0 {
		t.Fatalf("dangling = %v, want []", got)
	}
}

func TestSpecWithoutAnySecurity(t *testing.T) {
	bare := map[string]any{"openapi": "3.0.0", "paths": map[string]any{"/x": map[string]any{"get": map[string]any{}}}}
	if got := SecuritySchemes(bare); len(got) != 0 {
		t.Fatalf("schemes = %v, want {}", got)
	}
	inventory := SpecSecurityInventory(bare)
	if len(inventory) != 1 {
		t.Fatalf("inventory = %v, want one item", inventory)
	}
	if inventory[0].State != "undeclared" {
		t.Fatalf("state = %q, want undeclared", inventory[0].State)
	}
}
