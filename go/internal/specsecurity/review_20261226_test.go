package specsecurity

// Review 2026-12-26: security-requirement accounting. An
// x- extension in paths declares no operation and no
// scheme reference, and a scheme named by a requirement
// map missing its list is still a dangling reference even
// though the malformed shape earns no secured state.

import (
	"reflect"
	"testing"
)

func TestReview20261226PathExtensionDeclaresNothing(t *testing.T) {
	spec := map[string]any{
		"paths": map[string]any{
			"x-internal": map[string]any{
				"get": map[string]any{
					"security": []any{
						map[string]any{"ghostExt": []any{}},
					},
				},
			},
			"/x-real": map[string]any{"get": map[string]any{
				"security": []any{},
			}},
			"/users": map[string]any{"get": map[string]any{}},
		},
	}
	inv := SpecSecurityInventory(spec)
	if len(inv) != 2 {
		t.Fatalf("inventory=%+v, want only /x-real and /users", inv)
	}
	for _, row := range inv {
		if row.Path != "/x-real" && row.Path != "/users" {
			t.Errorf("extension inventoried as operation %+v", row)
		}
	}
	if got := DanglingSchemeReferences(spec); len(got) != 0 {
		t.Errorf("dangling=%v, want none from an x- extension", got)
	}
}

// A requirement map without the list around it declares
// nothing (state stays undeclared, never secured or
// global), but the scheme names it carries are still
// references the spec never defines: dropping them hid
// the paperwork bug entirely. Bare string shapes remain
// non-references, as previously pinned.
func TestReview20261226MalformedSecurityShapesStillDangle(t *testing.T) {
	spec := map[string]any{
		"security": map[string]any{"ghostGlobal": []any{}},
		"components": map[string]any{"securitySchemes": map[string]any{
			"defined": map[string]any{"type": "http", "scheme": "bearer"},
		}},
		"paths": map[string]any{
			"/a": map[string]any{"get": map[string]any{
				"security": []any{"ghostList"},
			}},
			"/b": map[string]any{"get": map[string]any{
				"security": "ghostString",
			}},
			"/c": map[string]any{"get": map[string]any{
				"security": map[string]any{"ghostMap": []any{}},
			}},
			"/d": map[string]any{"get": map[string]any{
				"security": []any{
					map[string]any{"defined": []any{}},
				},
			}},
			"/e": map[string]any{"get": map[string]any{}},
		},
	}
	want := []string{"ghostGlobal", "ghostMap"}
	if got := DanglingSchemeReferences(spec); !reflect.DeepEqual(got, want) {
		t.Errorf("dangling=%v, want %v", got, want)
	}
	states := map[string]string{}
	for _, row := range SpecSecurityInventory(spec) {
		states[row.Path] = row.State
	}
	for path, wantState := range map[string]string{
		"/a": "undeclared", "/b": "undeclared", "/c": "undeclared",
		"/d": "secured", "/e": "undeclared",
	} {
		if states[path] != wantState {
			t.Errorf("%s state=%q, want %q (all %v)",
				path, states[path], wantState, states)
		}
	}
}

// Positive control: an ordinary sample spec's accounting
// is unchanged — global requirement inherited, operation
// [] overrides to public, an empty alternative makes auth
// optional, an operation requirement is secured, and with
// no global requirement an operation with none is
// undeclared. Each operation is counted exactly once.
func TestReview20261226SampleSpecAccountingUnchanged(t *testing.T) {
	spec := map[string]any{
		"servers":  []any{map[string]any{"url": "https://lab.test/api"}},
		"security": []any{map[string]any{"bearerAuth": []any{}}},
		"components": map[string]any{"securitySchemes": map[string]any{
			"bearerAuth": map[string]any{"type": "http", "scheme": "bearer"},
		}},
		"paths": map[string]any{
			"/users": map[string]any{"get": map[string]any{}},
			"/health": map[string]any{"get": map[string]any{
				"security": []any{},
			}},
			"/me": map[string]any{"get": map[string]any{
				"security": []any{
					map[string]any{"bearerAuth": []any{}},
					map[string]any{},
				},
			}},
			"/admin": map[string]any{"post": map[string]any{
				"security": []any{
					map[string]any{"bearerAuth": []any{}},
				},
			}},
		},
	}
	inv := SpecSecurityInventory(spec)
	if len(inv) != 4 {
		t.Fatalf("inventory=%+v, want 4 operations", inv)
	}
	states := map[string]string{}
	for _, row := range inv {
		states[row.Method+" "+row.Path] = row.State
	}
	for key, want := range map[string]string{
		"GET /api/users":  "global",
		"GET /api/health": "public",
		"GET /api/me":     "optional",
		"POST /api/admin": "secured",
	} {
		if states[key] != want {
			t.Errorf("%s state=%q, want %q (all %v)", key, states[key], want, states)
		}
	}
	if got := DanglingSchemeReferences(spec); len(got) != 0 {
		t.Errorf("dangling=%v, want none", got)
	}

	noGlobal := map[string]any{"paths": map[string]any{
		"/open": map[string]any{"get": map[string]any{}},
	}}
	inv = SpecSecurityInventory(noGlobal)
	if len(inv) != 1 || inv[0].State != "undeclared" {
		t.Fatalf("no-global inventory=%+v, want one undeclared", inv)
	}
}
