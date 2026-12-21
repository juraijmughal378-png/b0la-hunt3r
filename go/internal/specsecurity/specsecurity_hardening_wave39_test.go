package specsecurity

// Wave39 reviewer second pass: a valid later security
// alternative is not voided by a malformed first one,
// local $ref path items and scheme definitions resolve,
// absolute-URL path keys do not leak their authority,
// and an http scheme with only a bearerFormat renders
// cleanly.

import (
	"reflect"
	"strings"
	"testing"
)

// Alternatives are OR-ed: [malformed, {bearerAuth: []}]
// declares authentication, operation-level and global.
// The schemes reported are the first valid alternative's.
func TestWave39LaterValidAlternativeSecures(t *testing.T) {
	bearer := map[string]any{"bearerAuth": []any{}}
	cases := []struct {
		name    string
		sec     any
		global  bool
		state   string
		schemes []string
	}{
		{"null then bearer", []any{nil, bearer}, false, "secured", []string{"bearerAuth"}},
		{"string then bearer", []any{"bearerAuth", bearer}, false, "secured", []string{"bearerAuth"}},
		{"blank then bearer", []any{map[string]any{"": []any{}}, bearer}, false, "secured", []string{"bearerAuth"}},
		{"bad scopes then bearer", []any{map[string]any{"bearerAuth": "bad"}, bearer}, false, "secured", []string{"bearerAuth"}},
		{"two malformed then bearer", []any{nil, 42, bearer}, false, "secured", []string{"bearerAuth"}},
		{"global null then bearer", []any{nil, bearer}, true, "global", []string{"bearerAuth"}},
		{"all malformed", []any{nil, "x", map[string]any{"": []any{}}}, false, "undeclared", []string{}},
		{"first valid wins schemes", []any{map[string]any{"apiKey": []any{}}, bearer}, false, "secured", []string{"apiKey"}},
	}
	for _, tc := range cases {
		inv := SpecSecurityInventory(wave63Spec(tc.sec, tc.global))
		if len(inv) != 1 {
			t.Fatalf("%s: inventory = %+v", tc.name, inv)
		}
		if inv[0].State != tc.state || !reflect.DeepEqual(inv[0].Schemes, tc.schemes) {
			t.Errorf("%s: = %q %v, want %q %v", tc.name, inv[0].State, inv[0].Schemes, tc.state, tc.schemes)
		}
	}
}

// A path declared by local $ref inventories the
// referenced operations (with their security states and
// dangling references); local sibling operations win
// over referenced ones; cycles, external and broken
// references fall back to the local declaration without
// hanging or inventing operations.
func TestWave39PathItemRefResolution(t *testing.T) {
	spec := map[string]any{
		"paths": map[string]any{
			"/x": map[string]any{"$ref": "#/components/pathItems/X"},
			"/y": map[string]any{
				"$ref": "#/components/pathItems/X",
				"get":  map[string]any{"security": []any{}},
			},
		},
		"components": map[string]any{"pathItems": map[string]any{
			"X": map[string]any{
				"get":  map[string]any{"security": []any{map[string]any{"ghost": []any{}}}},
				"post": map[string]any{},
			},
		}},
	}
	inv := SpecSecurityInventory(spec)
	if len(inv) != 4 {
		t.Fatalf("inventory = %+v, want /x GET+POST and /y GET+POST", inv)
	}
	byKey := map[string]string{}
	for _, op := range inv {
		byKey[op.Path+" "+op.Method] = op.State
	}
	want := map[string]string{
		"/x GET": "secured", "/x POST": "undeclared",
		"/y GET": "public", "/y POST": "undeclared",
	}
	if !reflect.DeepEqual(byKey, want) {
		t.Fatalf("states = %v, want %v (inventory %+v)", byKey, want, inv)
	}
	if got := DanglingSchemeReferences(spec); !reflect.DeepEqual(got, []string{"ghost"}) {
		t.Fatalf("dangling = %q, want [ghost] via $ref path item", got)
	}
	// Escaped pointer tokens: ~1 is '/', %20 is a space.
	spec = map[string]any{
		"paths": map[string]any{"/x": map[string]any{"$ref": "#/components/pathItems/a~1b%20c"}},
		"components": map[string]any{"pathItems": map[string]any{
			"a/b c": map[string]any{"get": map[string]any{}},
		}},
	}
	if inv := SpecSecurityInventory(spec); len(inv) != 1 || inv[0].Method != "GET" {
		t.Fatalf("escaped-ref inventory = %+v, want one GET", inv)
	}
	// Cycle, external and broken references: no hang, no
	// invented operations, local siblings still judged.
	for name, item := range map[string]map[string]any{
		"self cycle": {"$ref": "#/paths/~1x", "get": map[string]any{}},
		"external":   {"$ref": "other.yaml#/components/pathItems/X", "get": map[string]any{}},
		"broken":     {"$ref": "#/components/pathItems/nope", "get": map[string]any{}},
		"non-string": {"$ref": 42, "get": map[string]any{}},
	} {
		spec := map[string]any{"paths": map[string]any{"/x": item}}
		if inv := SpecSecurityInventory(spec); len(inv) != 1 || inv[0].State != "undeclared" {
			t.Errorf("%s inventory = %+v, want one undeclared GET", name, inv)
		}
	}
	// Mutual cycle between two components.
	spec = map[string]any{
		"paths": map[string]any{"/x": map[string]any{"$ref": "#/components/pathItems/A"}},
		"components": map[string]any{"pathItems": map[string]any{
			"A": map[string]any{"$ref": "#/components/pathItems/B", "get": map[string]any{}},
			"B": map[string]any{"$ref": "#/components/pathItems/A", "post": map[string]any{}},
		}},
	}
	if inv := SpecSecurityInventory(spec); len(inv) != 2 {
		t.Fatalf("mutual-cycle inventory = %+v, want GET+POST", inv)
	}
}

// A scheme defined by a local $ref describes as its
// target, including through a chain; broken, external
// and cyclic references stay "unknown".
func TestWave39SchemeRefResolution(t *testing.T) {
	spec := map[string]any{"components": map[string]any{"securitySchemes": map[string]any{
		"alias":  map[string]any{"$ref": "#/components/securitySchemes/real"},
		"chain":  map[string]any{"$ref": "#/components/securitySchemes/alias"},
		"real":   map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
		"broken": map[string]any{"$ref": "#/components/securitySchemes/nope"},
		"ext":    map[string]any{"$ref": "other.yaml#/components/securitySchemes/real"},
		"cycleA": map[string]any{"$ref": "#/components/securitySchemes/cycleB"},
		"cycleB": map[string]any{"$ref": "#/components/securitySchemes/cycleA"},
	}}}
	got := SecuritySchemes(spec)
	for name, want := range map[string]string{
		"alias": "http/bearer (JWT)", "chain": "http/bearer (JWT)",
		"real": "http/bearer (JWT)", "broken": "unknown",
		"ext": "unknown", "cycleA": "unknown", "cycleB": "unknown",
	} {
		if got[name] != want {
			t.Errorf("scheme %s = %q, want %q (all %v)", name, got[name], want, got)
		}
	}
}

// An absolute-URL or protocol-relative path key renders
// as its path only: scheme, host and userinfo are not
// route structure and must not leak into the inventory.
// An ordinary path containing "://" later stays intact.
func TestWave39AbsoluteURLPathKey(t *testing.T) {
	for path, want := range map[string]string{
		"https://api.example.test/users/123456":     "/users/{id}",
		"http://user:pass@internal.test:8443/admin": "/admin",
		"//internal.test/users":                     "/users",
		"https://api.example.test":                  "/",
		"/redirect/https://example.test/x":          "/redirect/https://example.test/x",
		"/users/{id}":                               "/users/{id}",
	} {
		if got := safePath(path); got != want {
			t.Errorf("safePath(%q) = %q, want %q", path, got, want)
		}
	}
	spec := map[string]any{"paths": map[string]any{
		"https://internal.example.test/users": map[string]any{"get": map[string]any{}},
	}}
	inv := SpecSecurityInventory(spec)
	if len(inv) != 1 || strings.Contains(inv[0].Path, "internal") {
		t.Fatalf("inventory = %+v, want host stripped", inv)
	}
}

// An http scheme carrying only a bearerFormat renders
// "http (JWT)", not "http/ (JWT)"; the ordinary forms
// are unchanged.
func TestWave39HTTPDescriptionForms(t *testing.T) {
	spec := map[string]any{"components": map[string]any{"securitySchemes": map[string]any{
		"fmtOnly": map[string]any{"type": "http", "bearerFormat": "JWT"},
		"bare":    map[string]any{"type": "http"},
		"full":    map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
		"basic":   map[string]any{"type": "http", "scheme": "basic"},
	}}}
	got := SecuritySchemes(spec)
	for name, want := range map[string]string{
		"fmtOnly": "http (JWT)", "bare": "http",
		"full": "http/bearer (JWT)", "basic": "http/basic",
	} {
		if got[name] != want {
			t.Errorf("scheme %s = %q, want %q", name, got[name], want)
		}
	}
}
