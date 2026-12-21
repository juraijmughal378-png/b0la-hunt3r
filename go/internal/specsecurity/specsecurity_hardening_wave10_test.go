package specsecurity

// Extra wave10 Z2 hardening: method keys recognised
// under any case/padding (matching coverage), native
// numeric scalars from the JSON/YAML spec loader, and
// invisible format characters in rendered names/paths.

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

// An operation coverage inventories must not vanish from
// the security inventory over method capitalisation or
// padding, and its dangling references still count.
// Duplicate spellings are distinct declarations.
func TestWave10MethodSpellingInventory(t *testing.T) {
	spec := map[string]any{
		"paths": map[string]any{"/x": map[string]any{
			"GET":    map[string]any{},
			" get ":  map[string]any{"security": []any{}},
			"PoSt":   map[string]any{"security": []any{map[string]any{"ghost": []any{}}}},
			"trace":  map[string]any{},
			"getAll": map[string]any{},
		}},
	}
	inv := SpecSecurityInventory(spec)
	if len(inv) != 3 {
		t.Fatalf("inventory = %+v, want GET x2 + POST", inv)
	}
	states := map[string]int{}
	for _, op := range inv {
		states[op.Method+"/"+op.State]++
	}
	want := map[string]int{"GET/undeclared": 1, "GET/public": 1, "POST/secured": 1}
	if !reflect.DeepEqual(states, want) {
		t.Fatalf("states = %v, want %v (inventory %+v)", states, want, inv)
	}
	if got := DanglingSchemeReferences(spec); !reflect.DeepEqual(got, []string{"ghost"}) {
		t.Fatalf("dangling = %q, want [ghost] from the PoSt operation", got)
	}
	// Deterministic across runs despite map iteration.
	for i := 0; i < 20; i++ {
		if again := SpecSecurityInventory(spec); !reflect.DeepEqual(again, inv) {
			t.Fatalf("run %d differs: %+v vs %+v", i, again, inv)
		}
	}
	// A padded path key renders trimmed, like coverage.
	spec = map[string]any{"paths": map[string]any{
		"  /padded  ": map[string]any{"get": map[string]any{}},
	}}
	if inv := SpecSecurityInventory(spec); len(inv) != 1 || inv[0].Path != "/padded" {
		t.Fatalf("padded path inventory = %+v, want /padded", inv)
	}
}

// The loader's JSON path yields float64 and its YAML
// path int: native numerics render like json.Number,
// zero is falsy, and non-finite floats never render.
func TestWave10NativeNumericScalars(t *testing.T) {
	spec := map[string]any{"components": map[string]any{"securitySchemes": map[string]any{
		"intFmt":   map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": 7},
		"floatFmt": map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": 1.5},
		"intZero":  map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": 0},
		"floatZero": map[string]any{"type": "http", "scheme": "bearer",
			"bearerFormat": float64(0)},
		"nanFmt": map[string]any{"type": "http", "scheme": "bearer",
			"bearerFormat": math.NaN()},
		"infFmt": map[string]any{"type": "http", "scheme": "bearer",
			"bearerFormat": math.Inf(1)},
		"int64Fmt": map[string]any{"type": "http", "scheme": "bearer",
			"bearerFormat": int64(42)},
	}}}
	got := SecuritySchemes(spec)
	for name, want := range map[string]string{
		"intFmt": "http/bearer (7)", "floatFmt": "http/bearer (1.5)",
		"intZero": "http/bearer", "floatZero": "http/bearer",
		"nanFmt": "http/bearer", "infFmt": "http/bearer",
		"int64Fmt": "http/bearer (42)",
	} {
		if got[name] != want {
			t.Errorf("%s = %q, want %q", name, got[name], want)
		}
	}
}

// Invisible tag characters, variation selectors and
// Hangul fillers are neutralised in rendered names and
// paths, so a lookalike cannot render as the plain name.
func TestWave10InvisibleFormatCharacters(t *testing.T) {
	for _, name := range []string{
		"admin\U000e0001", "admin\ufe0f", "admin\u3164",
		"admin\u034f", "admin\u115f", "admin\U000e0100",
	} {
		if got := safeSchemeName(name); got != "admin?" {
			t.Errorf("safeSchemeName(%q) = %q, want admin?", name, got)
		}
	}
	spec := map[string]any{"paths": map[string]any{
		"/x\U000e0001admin": map[string]any{"get": map[string]any{}},
	}}
	inv := SpecSecurityInventory(spec)
	if len(inv) != 1 || strings.ContainsRune(inv[0].Path, '\U000e0001') {
		t.Fatalf("inventory = %+v, want tag character neutralised", inv)
	}
}

// Remaining native numeric shapes: uint64 renders and
// zero of every numeric type is falsy.
func TestWave10NativeNumericShapes(t *testing.T) {
	spec := map[string]any{"components": map[string]any{"securitySchemes": map[string]any{
		"uintFmt": map[string]any{"type": "http", "scheme": "bearer",
			"bearerFormat": uint64(9)},
		"uintZero": map[string]any{"type": "http", "scheme": "bearer",
			"bearerFormat": uint64(0)},
		"int64Zero": map[string]any{"type": "http", "scheme": "bearer",
			"bearerFormat": int64(0)},
	}}}
	got := SecuritySchemes(spec)
	if got["uintFmt"] != "http/bearer (9)" || got["uintZero"] != "http/bearer" ||
		got["int64Zero"] != "http/bearer" {
		t.Fatalf("schemes = %v", got)
	}
	for value, want := range map[any]string{
		7: "7", int64(-3): "-3", uint64(9): "9", 1.5: "1.5",
	} {
		if got := pythonStr(value, ""); got != want {
			t.Errorf("pythonStr(%#v) = %q, want %q", value, got, want)
		}
	}
}
