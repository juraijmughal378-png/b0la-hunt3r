package coverage

// Review 2026-12-26: spec/coverage accounting. A literal {}
// segment is not a parameter, an x- extension in paths is
// not an operation, a present-but-unusable servers override
// must not inherit the global prefix, and server-variable
// substitution must not depend on map iteration order.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Renamed parameters are one route, but a literal {} segment
// (or a literal {} beside a parameter) is a different route:
// erasing placeholder names to "{}" collapsed them, dropping
// one operation from the inventory and sharing its coverage
// hits with the parameterised namesake.
func TestReview20261226LiteralBracesAreNotParameters(t *testing.T) {
	spec := map[string]any{"paths": map[string]any{
		"/users/{}":      map[string]any{"get": map[string]any{}},
		"/users/{id}":    map[string]any{"get": map[string]any{}},
		"/files/{}.json": map[string]any{"get": map[string]any{}},
		"/files/{id}.json": map[string]any{
			"get": map[string]any{},
		},
		"/a/{id}{}": map[string]any{"get": map[string]any{}},
		"/a/{}{id}": map[string]any{"get": map[string]any{}},
	}}
	if ops := SpecOperations(spec); len(ops) != 6 {
		t.Fatalf("ops=%+v, want 6 distinct routes", ops)
	}
	rows := []models.Operation{
		{Method: "GET", Path: "/users/{}"},
		{Method: "GET", Path: "/users/{id}"},
	}
	report := CoverageReport(rows, []models.Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://lab.test/users/123"},
	})
	if report[0].Hits != 0 || report[1].Hits != 1 {
		t.Errorf("param traffic hits=%d/%d, want literal 0, param 1",
			report[0].Hits, report[1].Hits)
	}
	report = CoverageReport(rows, []models.Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://lab.test/users/%7B%7D"},
	})
	if report[0].Hits != 1 || report[1].Hits != 0 {
		t.Errorf("literal traffic hits=%d/%d, want literal 1, param 0",
			report[0].Hits, report[1].Hits)
	}
	// Renamed parameters still collapse and share coverage.
	spec = map[string]any{"paths": map[string]any{
		"/users/{id}":   map[string]any{"get": map[string]any{}},
		"/users/{name}": map[string]any{"get": map[string]any{}},
	}}
	if ops := SpecOperations(spec); len(ops) != 1 {
		t.Fatalf("renamed-param ops=%+v, want 1 route", ops)
	}
}

// An x- key in the paths object is a specification
// extension, not a path item: its value may happen to carry
// a "get" key, but it declares no operation. A real route
// whose first segment starts x- still counts.
func TestReview20261226PathExtensionIsNotAnOperation(t *testing.T) {
	spec := map[string]any{"paths": map[string]any{
		"x-internal": map[string]any{
			"get": map[string]any{"operationId": "notAnOp"},
		},
		" x-owners": map[string]any{
			"post": map[string]any{},
		},
		"/x-real": map[string]any{"get": map[string]any{}},
		"/users":  map[string]any{"get": map[string]any{}},
	}}
	ops := SpecOperations(spec)
	if len(ops) != 2 {
		t.Fatalf("ops=%+v, want only /x-real and /users", ops)
	}
	for _, op := range ops {
		if op.Path != "/x-real" && op.Path != "/users" {
			t.Errorf("extension inventoried as operation %+v", op)
		}
	}
}

// A servers declaration at operation/path-item level
// overrides the global list. When that declaration is
// present but unusable (empty, not a list, no usable URL)
// the operation must not silently inherit the global
// prefix: traffic to the global prefix would then read as
// covering an operation that never declared it. The
// operation is inventoried at its bare path instead.
func TestReview20261226UnusableServersDoNotInheritGlobal(t *testing.T) {
	for name, servers := range map[string]any{
		"empty list":   []any{},
		"not a list":   "/internal",
		"no url":       []any{map[string]any{"description": "x"}},
		"url not text": []any{map[string]any{"url": 123}},
		"entry not map": []any{
			"https://lab.test/internal",
		},
	} {
		spec := map[string]any{
			"servers": []any{map[string]any{"url": "https://lab.test/api"}},
			"paths": map[string]any{
				"/admin": map[string]any{"get": map[string]any{
					"servers": servers,
				}},
				"/users": map[string]any{"get": map[string]any{}},
			},
		}
		paths := laneLOpPaths(SpecOperations(spec))
		if !paths["GET /admin"] || paths["GET /api/admin"] {
			t.Errorf("%s: paths=%v, want bare /admin, no /api/admin",
				name, paths)
		}
		if !paths["GET /api/users"] {
			t.Errorf("%s: paths=%v, want global /api/users kept",
				name, paths)
		}
	}
	// A usable override still wins, and a path-item override
	// that is unusable behaves the same way.
	spec := map[string]any{
		"servers": []any{map[string]any{"url": "https://lab.test/api"}},
		"paths": map[string]any{
			"/admin": map[string]any{"get": map[string]any{
				"servers": []any{map[string]any{"url": "/internal"}},
			}},
			"/panel": map[string]any{
				"servers": []any{},
				"get":     map[string]any{},
			},
		},
	}
	paths := laneLOpPaths(SpecOperations(spec))
	if !paths["GET /internal/admin"] || !paths["GET /panel"] ||
		paths["GET /api/panel"] {
		t.Errorf("paths=%v, want /internal/admin and bare /panel", paths)
	}
}

// Server-variable defaults substitute in one pass over the
// URL: a default that itself spells "{other}" is inserted
// verbatim (staying a template segment), never re-scanned
// depending on which variable the map iteration visited
// first. The inventory must be identical on every run.
func TestReview20261226ServerVariableSubstitutionIsSinglePass(t *testing.T) {
	for run := 0; run < 50; run++ {
		spec := map[string]any{
			"servers": []any{map[string]any{
				"url": "https://lab.test/{a}/api",
				"variables": map[string]any{
					"a": map[string]any{"default": "{b}"},
					"b": map[string]any{"default": "v2"},
				},
			}},
			"paths": map[string]any{
				"/users": map[string]any{"get": map[string]any{}},
			},
		}
		ops := SpecOperations(spec)
		if len(ops) != 1 || ops[0].Path != "/{b}/api/users" {
			t.Fatalf("run %d: ops=%+v, want /{b}/api/users", run, ops)
		}
	}
}

// Positive control: an ordinary sample spec's accounting is
// unchanged — global prefix applied once, each declared
// operation inventoried once, prefixed traffic covers and
// bare traffic does not.
func TestReview20261226SampleSpecAccountingUnchanged(t *testing.T) {
	spec := map[string]any{
		"servers": []any{map[string]any{"url": "https://lab.test/api"}},
		"paths": map[string]any{
			"/users":  map[string]any{"get": map[string]any{}, "post": map[string]any{}},
			"/health": map[string]any{"get": map[string]any{}},
			"/users/{id}": map[string]any{
				"get":    map[string]any{},
				"delete": map[string]any{},
			},
		},
	}
	ops := SpecOperations(spec)
	if len(ops) != 5 {
		t.Fatalf("ops=%+v, want 5 operations", ops)
	}
	report := CoverageReport(ops, []models.Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://lab.test/api/users"},
		{IdentityLabel: "bob", Method: "GET",
			URL: "https://lab.test/users"},
	})
	hits := 0
	for _, row := range report {
		hits += row.Hits
		if row.Operation.Path == "/api/users" &&
			row.Operation.Method == "GET" {
			if row.Hits != 1 || len(row.CoveredBy) != 1 ||
				row.CoveredBy[0] != "alice" {
				t.Errorf("GET /api/users row=%+v, want 1 hit by alice", row)
			}
		}
	}
	if hits != 1 {
		t.Errorf("total hits=%d, want 1 (bare-path traffic covers nothing)", hits)
	}
}
