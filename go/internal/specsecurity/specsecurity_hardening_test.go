package specsecurity

// Hardening tests, 2026-12-15 daily build. Contract under
// test is the package doc: secured / public / global /
// undeclared states, scheme descriptions, dangling
// references sorted and de-duplicated, Python-mirror
// rendering. Tests that encode a contract the code does
// not yet meet are isolated and named in the header of
// the report; production code was not changed here.

import (
	"encoding/json"
	"reflect"
	"testing"
)

func hardeningSpec(paths map[string]any) map[string]any {
	return map[string]any{"openapi": "3.0.0", "paths": paths}
}

// Empty and malformed specs never panic and yield empty
// (non-nil) results.
func TestHardeningEmptyAndMalformedSpecs(t *testing.T) {
	for name, spec := range map[string]map[string]any{
		"nil spec":         nil,
		"empty spec":       {},
		"paths not map":    {"paths": "nope"},
		"paths nil":        {"paths": nil},
		"components str":   {"components": "nope"},
		"schemes not map":  {"components": map[string]any{"securitySchemes": []any{}}},
		"security not lst": {"security": map[string]any{"a": []any{}}, "paths": map[string]any{"/x": map[string]any{"get": map[string]any{}}}},
	} {
		if got := SecuritySchemes(spec); got == nil {
			t.Errorf("%s: SecuritySchemes nil, want empty map", name)
		}
		if got := SpecSecurityInventory(spec); got == nil {
			t.Errorf("%s: inventory nil, want empty slice", name)
		}
		if got := DanglingSchemeReferences(spec); got == nil {
			t.Errorf("%s: dangling nil, want empty slice", name)
		}
	}
	// Non-map operation details and non-method keys are
	// skipped; uppercase method keys are operations,
	// matching coverage.SpecOperations (wave10: an
	// operation coverage inventories must not vanish from
	// the security inventory over capitalisation).
	inv := SpecSecurityInventory(hardeningSpec(map[string]any{
		"/x": map[string]any{
			"get":        "not-a-map",
			"GET":        map[string]any{},
			"parameters": []any{},
			"summary":    "hi",
			"post":       map[string]any{},
		},
	}))
	if len(inv) != 2 || inv[0].Method != "GET" || inv[1].Method != "POST" ||
		inv[0].State != "undeclared" || inv[1].State != "undeclared" {
		t.Fatalf("inventory = %+v, want GET+POST undeclared", inv)
	}
}

// All seven methods inventoried, sorted by (path, method)
// regardless of map iteration order; deterministic over
// repeated runs and input not mutated.
func TestHardeningDeterministicSortedAndPure(t *testing.T) {
	spec := hardeningSpec(map[string]any{
		"/b": map[string]any{
			"options": map[string]any{}, "head": map[string]any{},
			"delete": map[string]any{}, "patch": map[string]any{},
			"put": map[string]any{}, "post": map[string]any{},
			"get": map[string]any{},
		},
		"/a": map[string]any{"get": map[string]any{"security": []any{}}},
	})
	before, _ := json.Marshal(spec)
	first := SpecSecurityInventory(spec)
	if len(first) != 8 {
		t.Fatalf("inventory len = %d, want 8: %+v", len(first), first)
	}
	if first[0].Path != "/a" || first[0].State != "public" {
		t.Fatalf("first = %+v, want /a public", first[0])
	}
	wantMethods := []string{"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"}
	for i, m := range wantMethods {
		if first[i+1].Method != m || first[i+1].Path != "/b" {
			t.Fatalf("entry %d = %+v, want /b %s", i+1, first[i+1], m)
		}
		if first[i+1].Schemes == nil {
			t.Fatalf("entry %d Schemes nil, want empty slice", i+1)
		}
	}
	for i := 0; i < 50; i++ {
		if got := SpecSecurityInventory(spec); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs: %+v vs %+v", i, got, first)
		}
		if got := DanglingSchemeReferences(spec); len(got) != 0 {
			t.Fatalf("dangling = %v, want none", got)
		}
	}
	after, _ := json.Marshal(spec)
	if string(before) != string(after) {
		t.Fatal("input spec mutated")
	}
	// Mutating a returned schemes map must not poison
	// later calls.
	schemes := SecuritySchemes(specWithGlobal())
	schemes["bearerAuth"] = "tampered"
	if again := SecuritySchemes(specWithGlobal()); again["bearerAuth"] == "tampered" {
		t.Fatal("returned map aliases shared state")
	}
}

// Operation-level requirement wins over global in both
// directions; global empty list is not a global
// requirement; first alternative only, names sorted.
func TestHardeningStatePrecedence(t *testing.T) {
	spec := specWithGlobal()
	paths := spec["paths"].(map[string]any)
	paths["/c"] = map[string]any{"get": map[string]any{
		"security": []any{
			map[string]any{"zeta": []any{}, "alpha": []any{}},
			map[string]any{"secondAlternative": []any{}},
		},
	}}
	byPath := map[string]struct {
		state   string
		schemes []string
	}{}
	for _, op := range SpecSecurityInventory(spec) {
		byPath[op.Path] = struct {
			state   string
			schemes []string
		}{op.State, op.Schemes}
	}
	if byPath["/a"].state != "global" || !reflect.DeepEqual(byPath["/a"].schemes, []string{"bearerAuth"}) {
		t.Fatalf("/a = %+v, want global [bearerAuth]", byPath["/a"])
	}
	if byPath["/b"].state != "public" || len(byPath["/b"].schemes) != 0 {
		t.Fatalf("/b = %+v, want public [] (op overrides global)", byPath["/b"])
	}
	if byPath["/c"].state != "secured" || !reflect.DeepEqual(byPath["/c"].schemes, []string{"alpha", "zeta"}) {
		t.Fatalf("/c = %+v, want secured [alpha zeta] first alternative sorted", byPath["/c"])
	}
	// Global security: [] declares nothing; operations
	// without their own requirement stay undeclared,
	// not global and not public.
	empty := hardeningSpec(map[string]any{"/x": map[string]any{"get": map[string]any{}}})
	empty["security"] = []any{}
	inv := SpecSecurityInventory(empty)
	if len(inv) != 1 || inv[0].State != "undeclared" {
		t.Fatalf("global [] inventory = %+v, want undeclared", inv)
	}
}

// Dangling references: every alternative counts (unlike
// the inventory's first-alternative schemes), global and
// operation level, de-duplicated, sorted, case-sensitive.
func TestHardeningDanglingAllAlternatives(t *testing.T) {
	spec := hardeningSpec(map[string]any{
		"/x": map[string]any{"get": map[string]any{
			"security": []any{
				map[string]any{"defined": []any{}, "missingB": []any{}},
				map[string]any{"missingA": []any{}, "missingB": []any{}},
			},
		}},
		"/y": map[string]any{"get": map[string]any{
			"security": []any{map[string]any{"Defined": []any{}}},
		}},
	})
	spec["security"] = []any{map[string]any{"globalMissing": []any{}, "defined": []any{}}}
	spec["components"] = map[string]any{"securitySchemes": map[string]any{
		"defined": map[string]any{"type": "oauth2", "flows": map[string]any{"implicit": map[string]any{}}},
	}}
	want := []string{"Defined", "globalMissing", "missingA", "missingB"}
	for i := 0; i < 25; i++ {
		if got := DanglingSchemeReferences(spec); !reflect.DeepEqual(got, want) {
			t.Fatalf("dangling = %v, want %v", got, want)
		}
	}
}

// Scheme descriptions for the documented shapes,
// including missing fields and case preservation.
func TestHardeningSchemeDescriptions(t *testing.T) {
	spec := map[string]any{"components": map[string]any{"securitySchemes": map[string]any{
		"noScheme":   map[string]any{"type": "http"},
		"capital":    map[string]any{"type": "http", "scheme": "Bearer"},
		"queryKey":   map[string]any{"type": "apiKey", "in": "query", "name": "api_key"},
		"bareKey":    map[string]any{"type": "apiKey"},
		"noType":     map[string]any{"scheme": "bearer"},
		"emptyDef":   map[string]any{},
		"formatNum":  map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": json.Number("7")},
		"formatZero": map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": json.Number("0")},
		"openid":     map[string]any{"type": "openIdConnect", "openIdConnectUrl": "https://example.test/.well-known"},
	}}}
	got := SecuritySchemes(spec)
	want := map[string]string{
		"noScheme":   "http",
		"capital":    "http/Bearer",
		"queryKey":   "apiKey query api_key",
		"bareKey":    "apiKey ? ?",
		"noType":     "unknown",
		"emptyDef":   "unknown",
		"formatNum":  "http/bearer (7)",
		"formatZero": "http/bearer",
		"openid":     "openIdConnect",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

// BUG (reported, not fixed): a malformed operation
// security value (null, a string, a map) is labelled
// "secured" with no schemes. Nothing declares
// protection there; the inventory must not overstate
// it — undeclared (or at least not secured) is the
// honest state. Python mirror has the same shape.
func TestHardeningMalformedSecurityNotSecured(t *testing.T) {
	for name, sec := range map[string]any{
		"null":   nil,
		"string": "bearerAuth",
		"map":    map[string]any{"bearerAuth": []any{}},
		"number": json.Number("1"),
	} {
		spec := hardeningSpec(map[string]any{
			"/x": map[string]any{"get": map[string]any{"security": sec}},
		})
		inv := SpecSecurityInventory(spec)
		if len(inv) != 1 {
			t.Fatalf("%s: inventory = %+v", name, inv)
		}
		if inv[0].State == "secured" {
			t.Errorf("%s: state = secured with schemes %v, want not secured", name, inv[0].Schemes)
		}
	}
}

// BUG (reported, not fixed): security: [{}] is OpenAPI's
// optional-authentication shape (empty requirement
// object). It is labelled "secured" with zero schemes,
// indistinguishable from a real requirement whose names
// failed to parse.
func TestHardeningOptionalAuthNotPlainSecured(t *testing.T) {
	spec := hardeningSpec(map[string]any{
		"/x": map[string]any{"get": map[string]any{
			"security": []any{map[string]any{}},
		}},
	})
	inv := SpecSecurityInventory(spec)
	if len(inv) != 1 {
		t.Fatalf("inventory = %+v", inv)
	}
	if inv[0].State == "secured" && len(inv[0].Schemes) == 0 {
		t.Errorf("optional auth [{}] = %+v, want a state distinct from secured-with-no-schemes", inv[0])
	}
}

// BUG (reported, not fixed): pythonStr/truthy diverge
// from the Python mirror they claim to follow. A present
// null type renders "unknown" here, str(None)="None" in
// Python; bearerFormat 0.0 / -0 are falsy in Python but
// truthy here, so "(0.0)" is appended.
func TestHardeningPythonMirrorNullAndZero(t *testing.T) {
	spec := map[string]any{"components": map[string]any{"securitySchemes": map[string]any{
		"nullType":   map[string]any{"type": nil},
		"floatZero":  map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": json.Number("0.0")},
		"negZero":    map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": json.Number("-0")},
		"nullScheme": map[string]any{"type": "http", "scheme": nil},
	}}}
	got := SecuritySchemes(spec)
	if got["nullType"] != "None" {
		t.Errorf("nullType = %q, want None (Python str(None))", got["nullType"])
	}
	if got["floatZero"] != "http/bearer" {
		t.Errorf("floatZero = %q, want http/bearer (0.0 falsy)", got["floatZero"])
	}
	if got["negZero"] != "http/bearer" {
		t.Errorf("negZero = %q, want http/bearer (-0 falsy)", got["negZero"])
	}
	if got["nullScheme"] != "http/None" {
		t.Errorf("nullScheme = %q, want http/None (Python str(None))", got["nullScheme"])
	}
}
