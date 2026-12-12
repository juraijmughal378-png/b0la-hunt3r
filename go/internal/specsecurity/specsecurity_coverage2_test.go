package specsecurity

import (
	"reflect"
	"testing"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were SecuritySchemes' unknown
// scheme kind, pythonStr's default rendering,
// requirementSchemes' non-list and non-map inputs,
// SpecSecurityInventory's non-map path item, and
// DanglingSchemeReferences' non-list requirement and
// non-map alternative.
func TestUnknownSchemeKind(t *testing.T) {
	spec := map[string]any{
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"mtls": map[string]any{"type": "mutualTLS"},
			},
		},
	}
	if got := SecuritySchemes(spec)["mtls"]; got != "mutualTLS" {
		t.Fatalf("unknown kind = %q, want mutualTLS", got)
	}
}

func TestPythonStrDefault(t *testing.T) {
	if got := pythonStr([]any{"a", "b"}, "?"); got != "[a b]" {
		t.Fatalf("slice = %q", got)
	}
	if got := pythonStr(false, "?"); got != "False" {
		t.Fatalf("false = %q", got)
	}
	if got := pythonStr(nil, "?"); got != "?" {
		t.Fatalf("nil = %q", got)
	}
}

func TestRequirementSchemesBadShapes(t *testing.T) {
	if got := requirementSchemes("not a list"); len(got) != 0 {
		t.Fatalf("non-list = %v", got)
	}
	if got := requirementSchemes([]any{}); len(got) != 0 {
		t.Fatalf("empty list = %v", got)
	}
	if got := requirementSchemes([]any{"not a map"}); len(got) != 0 {
		t.Fatalf("non-map first = %v", got)
	}
	if got := requirementSchemes([]any{map[string]any{"b": []any{}, "a": []any{}}}); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("names = %v, want a, b sorted", got)
	}
}

func TestInventorySkipsNonMapPathItem(t *testing.T) {
	spec := spec()
	spec["paths"].(map[string]any)["/broken"] = "not a map"
	inv := SpecSecurityInventory(spec)
	for _, op := range inv {
		if op.Path == "/broken" {
			t.Fatalf("non-map path item must be skipped: %+v", inv)
		}
	}
}

func TestDanglingSkipsBadShapes(t *testing.T) {
	// Global security that is not a list: no refs.
	spec := spec()
	spec["security"] = "not a list"
	if got := DanglingSchemeReferences(spec); len(got) != 1 || got[0] != "missingScheme" {
		t.Fatalf("dangling = %v, want only missingScheme", got)
	}
	// An alternative that is not a map: skipped.
	spec["paths"].(map[string]any)["/things"].(map[string]any)["get"] =
		map[string]any{"security": []any{"not a map", map[string]any{"alsoMissing": []any{}}}}
	if got := DanglingSchemeReferences(spec); !reflect.DeepEqual(got, []string{"alsoMissing", "missingScheme"}) {
		t.Fatalf("dangling = %v", got)
	}
}

// Coverage hardening (2026-12-12 extra): non-map path
// items are skipped, not panicked on.
func TestDanglingSkipsNonMapPathItem(t *testing.T) {
	spec := map[string]any{
		"paths": map[string]any{
			"/broken": "not-a-map",
			"/ok": map[string]any{
				"get": map[string]any{
					"security": []any{map[string]any{"missingScheme": []any{}}},
				},
			},
		},
	}
	got := DanglingSchemeReferences(spec)
	if len(got) != 1 || got[0] != "missingScheme" {
		t.Fatalf("dangling = %v", got)
	}
}
