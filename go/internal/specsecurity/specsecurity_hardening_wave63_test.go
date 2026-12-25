package specsecurity

// Wave 63 hardening: malformed/optional requirement
// alternatives (operation and global), secret-bearing
// scheme fields/names/paths never rendered verbatim,
// exact-identity lookalikes, determinism at scale.

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func wave63Spec(sec any, global bool) map[string]any {
	spec := map[string]any{"paths": map[string]any{
		"/x": map[string]any{"get": map[string]any{}},
	}}
	if global {
		spec["security"] = sec
	} else {
		spec["paths"].(map[string]any)["/x"].(map[string]any)["get"] =
			map[string]any{"security": sec}
	}
	return spec
}

// Only an empty requirement object {} is optional auth.
// A list whose alternatives are malformed (null, string,
// number) declares nothing; an empty alternative anywhere
// makes auth optional even when another alternative names
// a scheme. Same rules for the global requirement: a
// malformed or optional global must not label operations
// "global" (which reads as protected).
func TestWave63MalformedAndOptionalAlternatives(t *testing.T) {
	bearer := map[string]any{"bearerAuth": []any{}}
	cases := []struct {
		name    string
		sec     any
		global  bool
		state   string
		schemes []string
	}{
		{"op null alt", []any{nil}, false, "undeclared", []string{}},
		{"op string alt", []any{"bearerAuth"}, false, "undeclared", []string{}},
		{"op number alt", []any{42}, false, "undeclared", []string{}},
		{"op empty-name alt", []any{map[string]any{"": []any{}}}, false, "undeclared", []string{}},
		{"op blank-name alt", []any{map[string]any{"  ": []any{}}}, false, "undeclared", []string{}},
		{"op secured then optional", []any{bearer, map[string]any{}}, false, "optional", []string{"bearerAuth"}},
		{"op optional then secured", []any{map[string]any{}, bearer}, false, "optional", []string{"bearerAuth"}}, // lane L 2026-12-25: scheme list must not depend on alternative order
		{"global empty alt", []any{map[string]any{}}, true, "optional", []string{}},
		{"global string alt", []any{"bearerAuth"}, true, "undeclared", []string{}},
		{"global null alt", []any{nil}, true, "undeclared", []string{}},
		{"global secured then optional", []any{bearer, map[string]any{}}, true, "optional", []string{"bearerAuth"}},
		{"global secured", []any{bearer}, true, "global", []string{"bearerAuth"}},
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
	// Empty/blank scheme names are not dangling references
	// worth printing either.
	spec := wave63Spec([]any{map[string]any{"": []any{}, " ": []any{}}}, false)
	if got := DanglingSchemeReferences(spec); len(got) != 0 {
		t.Errorf("dangling blank names = %q, want none", got)
	}
}

// Scheme description fields are short structural tokens
// (type/scheme/in/name/bearerFormat). Container, cyclic,
// deep, whitespace/control-bearing, token-shaped or huge
// values must not be dumped into the description: a spec
// that mistakenly carries a credential there must not
// leak it into reports.
func TestWave63SchemeFieldsNeverLeakSecrets(t *testing.T) {
	const secret = "s3cr3t-canary-value-9f8e7d6c"
	cyclic := map[string]any{"token": secret}
	cyclic["self"] = cyclic
	deep := any(secret)
	for i := 0; i < 10000; i++ {
		deep = []any{deep}
	}
	spec := map[string]any{"components": map[string]any{"securitySchemes": map[string]any{
		"a": map[string]any{"type": []any{secret}},
		"b": map[string]any{"type": "http", "scheme": map[string]any{"k": secret}},
		"c": map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": cyclic},
		"d": map[string]any{"type": "apiKey", "in": []any{secret}, "name": deep},
		"e": map[string]any{"type": "http", "scheme": "bearer " + secret},
		"f": map[string]any{"type": "apiKey", "in": "header", "name": "X-Key: " + secret},
		"g": map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"},
		"h": map[string]any{"type": strings.Repeat(secret, 100)},
		"i": map[string]any{"type": "http\n" + secret, "scheme": "bearer"},
	}}}
	for name, desc := range SecuritySchemes(spec) {
		if strings.Contains(desc, secret) || strings.Contains(desc, "a1b2c3d4") {
			t.Errorf("scheme %s description leaks: %q", name, desc)
		}
		if len(desc) > 128 {
			t.Errorf("scheme %s description unbounded (%d chars)", name, len(desc))
		}
		if strings.ContainsAny(desc, "\n\r\t") {
			t.Errorf("scheme %s description carries controls: %q", name, desc)
		}
	}
	// Legitimate descriptions still render exactly.
	ok := SecuritySchemes(specWithGlobal())
	if ok["bearerAuth"] != "http/bearer" {
		t.Errorf("legit description = %q, want http/bearer", ok["bearerAuth"])
	}
}

// Token-shaped scheme names and concrete ID/token/query
// material in spec path keys must not ride into the
// inventory, scheme map or dangling list; ordinary
// templates stay verbatim.
func TestWave63NamesAndPathsRedacted(t *testing.T) {
	const token = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8"
	spec := map[string]any{
		"paths": map[string]any{
			"/things/{id}":    map[string]any{"get": map[string]any{"security": []any{map[string]any{token: []any{}}}}},
			"/reset/" + token: map[string]any{"get": map[string]any{}},
			"/users/123456/orders/550e8400-e29b-41d4-a716-446655440000": map[string]any{"get": map[string]any{}},
			"/x?api_key=" + token + "#frag":                             map[string]any{"get": map[string]any{}},
			"/evil\nFAKE secured":                                       map[string]any{"get": map[string]any{}},
		},
		"components": map[string]any{"securitySchemes": map[string]any{
			token: map[string]any{"type": "http", "scheme": "bearer"},
		}},
	}
	blob := fmt.Sprintf("%+v %+v %v", SpecSecurityInventory(spec), SecuritySchemes(spec), DanglingSchemeReferences(spec))
	if strings.Contains(blob, token) {
		t.Errorf("token leaked into output: %s", blob)
	}
	if strings.Contains(blob, "123456") || strings.Contains(blob, "550e8400") {
		t.Errorf("concrete ID leaked into output: %s", blob)
	}
	if strings.Contains(blob, "\nFAKE") || strings.Contains(blob, "api_key=") {
		t.Errorf("query/control material leaked into output: %s", blob)
	}
	found := false
	for _, op := range SpecSecurityInventory(spec) {
		if op.Path == "/things/{id}" {
			found = true
			if op.State != "secured" {
				t.Errorf("template op state = %q, want secured", op.State)
			}
		}
	}
	if !found {
		t.Errorf("ordinary template path not preserved: %+v", SpecSecurityInventory(spec))
	}
}

// Identity is exact: padded/case/encoded lookalikes of a
// defined scheme are dangling, and padded/uppercase type
// values do not earn the canonical description.
// Padded/uppercase method keys ARE operations since
// wave10, matching coverage.SpecOperations: scheme
// identity stays exact, method spelling does not hide an
// operation from the security inventory.
func TestWave63LookalikesStayDistinct(t *testing.T) {
	spec := map[string]any{
		"paths": map[string]any{"/x": map[string]any{
			" get": map[string]any{}, "GET": map[string]any{}, "get\n": map[string]any{},
			"post": map[string]any{"security": []any{
				map[string]any{"bearerAuth ": []any{}, "BearerAuth": []any{}, "bearer%41uth": []any{}},
			}},
		}},
		"components": map[string]any{"securitySchemes": map[string]any{
			"bearerAuth": map[string]any{"type": "http", "scheme": "bearer"},
			"padded":     map[string]any{"type": " http", "scheme": "bearer"},
			"upper":      map[string]any{"type": "HTTP", "scheme": "bearer"},
		}},
	}
	inv := SpecSecurityInventory(spec)
	if len(inv) != 4 {
		t.Fatalf("inventory = %+v, want 3 GET spellings + POST", inv)
	}
	for _, op := range inv[:3] {
		if op.Method != "GET" || op.State != "undeclared" {
			t.Fatalf("inventory = %+v, want GET spellings undeclared", inv)
		}
	}
	if inv[3].Method != "POST" || inv[3].State != "secured" {
		t.Fatalf("inventory = %+v, want POST secured last", inv)
	}
	want := []string{"BearerAuth", "bearer%41uth", "bearerAuth "}
	if got := DanglingSchemeReferences(spec); !reflect.DeepEqual(got, want) {
		t.Errorf("dangling = %q, want %q", got, want)
	}
	descs := SecuritySchemes(spec)
	if descs["padded"] == "http/bearer" || descs["upper"] == "http/bearer" {
		t.Errorf("lookalike type earned canonical description: %v", descs)
	}
}

// Determinism and scale: many paths/alternatives, output
// sorted and stable across runs (including paths that
// redact to the same template), dangling de-duplicated.
func TestWave63DeterministicAtScale(t *testing.T) {
	paths := map[string]any{}
	for i := 0; i < 2000; i++ {
		paths[fmt.Sprintf("/r%d/%d", i, 100000+i)] = map[string]any{
			"get": map[string]any{"security": []any{map[string]any{"missing": []any{}}}},
		}
	}
	// Two raw paths folding to one template, opposite states.
	paths["/u/111111"] = map[string]any{"get": map[string]any{"security": []any{}}}
	paths["/u/222222"] = map[string]any{"get": map[string]any{}}
	alts := make([]any, 0, 5000)
	for i := 0; i < 5000; i++ {
		alts = append(alts, map[string]any{fmt.Sprintf("missing%d", i%50): []any{}})
	}
	paths["/many"] = map[string]any{"get": map[string]any{"security": alts}}
	spec := map[string]any{"paths": paths}
	first := SpecSecurityInventory(spec)
	if len(first) != 2003 {
		t.Fatalf("inventory len = %d, want 2003", len(first))
	}
	for i := 0; i < 20; i++ {
		if got := SpecSecurityInventory(spec); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d inventory differs", i)
		}
	}
	dangling := DanglingSchemeReferences(spec)
	if len(dangling) != 51 { // missing + missing0..49
		t.Fatalf("dangling len = %d, want 51: %v", len(dangling), dangling)
	}
	if !reflect.DeepEqual(dangling, DanglingSchemeReferences(spec)) {
		t.Fatal("dangling not deterministic")
	}
}
