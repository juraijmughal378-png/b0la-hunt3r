package coverage

// Lane L (2026-12-25) adversarial spec/coverage hardening:
// server/basePath prefixes, $ref declarations, partial
// template segments, duplicate JSON keys, and control-byte
// segments must not hide operations or fabricate coverage.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func laneLOpPaths(ops []models.Operation) map[string]bool {
	paths := map[string]bool{}
	for _, op := range ops {
		paths[op.Method+" "+op.Path] = true
	}
	return paths
}

// A prefixed spec's operations live under the prefix: bare-path
// traffic does not cover them, prefixed traffic does.
func TestLaneL20261225ServerAndBasePathPrefixes(t *testing.T) {
	for name, spec := range map[string]map[string]any{
		"basePath": {
			"basePath": "/api/v1/",
			"paths":    map[string]any{"/users": map[string]any{"get": map[string]any{}}},
		},
		"servers": {
			"servers": []any{map[string]any{"url": "https://user:pass@lab.test/api/v1?token=x"}},
			"paths":   map[string]any{"/users": map[string]any{"get": map[string]any{}}},
		},
		"relative server": {
			"servers": []any{map[string]any{"url": "api/v1"}},
			"paths":   map[string]any{"/users": map[string]any{"get": map[string]any{}}},
		},
	} {
		ops := SpecOperations(spec)
		if len(ops) != 1 || ops[0].Path != "/api/v1/users" {
			t.Fatalf("%s: ops=%+v, want GET /api/v1/users", name, ops)
		}
		if op := OperationForURL(ops, "GET", "https://lab.test/users"); op != nil {
			t.Errorf("%s: bare-path traffic covered %+v, want nil", name, op)
		}
		if op := OperationForURL(ops, "GET", "https://lab.test/api/v1/users"); op == nil {
			t.Errorf("%s: prefixed traffic did not cover the operation", name)
		}
	}

	// Operation servers override the global list; distinct
	// server prefixes each inventory the operation.
	spec := map[string]any{
		"servers": []any{
			map[string]any{"url": "https://lab.test/api"},
			map[string]any{"url": "https://other.test/v2"},
			map[string]any{"url": "https://lab.test/api"},
		},
		"paths": map[string]any{
			"/users": map[string]any{"get": map[string]any{}},
			"/admin": map[string]any{"get": map[string]any{
				"servers": []any{map[string]any{"url": "/internal"}},
			}},
		},
	}
	paths := laneLOpPaths(SpecOperations(spec))
	for _, want := range []string{"GET /api/users", "GET /v2/users", "GET /internal/admin"} {
		if !paths[want] {
			t.Errorf("missing %q in %v", want, paths)
		}
	}
	if paths["GET /api/admin"] || paths["GET /users"] {
		t.Errorf("override/bare path leaked into inventory: %v", paths)
	}

	// Server variables: a declared default substitutes, an
	// undeclared one stays a template segment.
	spec = map[string]any{
		"servers": []any{map[string]any{
			"url": "https://lab.test/{version}/api",
			"variables": map[string]any{
				"version": map[string]any{"default": "v2"},
			},
		}},
		"paths": map[string]any{"/users": map[string]any{"get": map[string]any{}}},
	}
	if ops := SpecOperations(spec); len(ops) != 1 || ops[0].Path != "/v2/api/users" {
		t.Fatalf("variable default ops=%+v, want /v2/api/users", ops)
	}
	spec["servers"] = []any{map[string]any{"url": "https://lab.test/{version}/api"}}
	ops := SpecOperations(spec)
	if len(ops) != 1 || ops[0].Path != "/{version}/api/users" {
		t.Fatalf("variable template ops=%+v, want /{version}/api/users", ops)
	}
	if op := OperationForURL(ops, "GET", "https://lab.test/v9/api/users"); op == nil {
		t.Error("templated server prefix did not match concrete version")
	}
}

// A path item (or operation) declared by local $ref inventories
// the referenced operations; siblings win; broken/external/
// cyclic references fall back to the local declaration.
func TestLaneL20261225RefDeclarationsInventoried(t *testing.T) {
	spec := map[string]any{
		"paths": map[string]any{
			"/refonly": map[string]any{"$ref": "#/components/pathItems/X"},
			"/mixed": map[string]any{
				"$ref": "#/components/pathItems/X",
				"post": map[string]any{"operationId": "localPost"},
			},
			"/opref": map[string]any{
				"get": map[string]any{"$ref": "#/components/operations/Y"},
			},
			"/broken": map[string]any{
				"$ref": "#/components/pathItems/nope",
				"get":  map[string]any{"operationId": "brokenLocal"},
			},
			"/external": map[string]any{
				"$ref": "other.yaml#/components/pathItems/X",
				"get":  map[string]any{"operationId": "externalLocal"},
			},
		},
		"components": map[string]any{
			"pathItems": map[string]any{"X": map[string]any{
				"get": map[string]any{"operationId": "refGet"},
			}},
			"operations": map[string]any{"Y": map[string]any{"operationId": "opRefGet"}},
		},
	}
	byPath := map[string]string{}
	for _, op := range SpecOperations(spec) {
		byPath[op.Method+" "+op.Path] = op.OperationID
	}
	want := map[string]string{
		"GET /refonly":  "refGet",
		"GET /mixed":    "refGet",
		"POST /mixed":   "localPost",
		"GET /opref":    "opRefGet",
		"GET /broken":   "brokenLocal",
		"GET /external": "externalLocal",
	}
	for key, id := range want {
		if byPath[key] != id {
			t.Errorf("%s operationId=%q, want %q (all %v)", key, byPath[key], id, byPath)
		}
	}
}

// Partial template segments match around their literal parts,
// rank between literal and pure-parameter segments, and
// renamed-parameter spellings are one route.
func TestLaneL20261225PartialTemplateSegments(t *testing.T) {
	ops := []models.Operation{
		{Method: "GET", Path: "/files/{id}.json", OperationID: "partial"},
		{Method: "GET", Path: "/files/{name}", OperationID: "pure"},
		{Method: "GET", Path: "/files/report.json", OperationID: "literal"},
		{Method: "GET", Path: "/v{version}/users", OperationID: "versioned"},
		{Method: "GET", Path: "/dl/{name}.{ext}", OperationID: "twoParams"},
	}
	cases := map[string]string{
		"https://lab.test/files/report.json": "literal",
		"https://lab.test/files/data.json":   "partial",
		"https://lab.test/files/data.xml":    "pure",
		"https://lab.test/v2/users":          "versioned",
		"https://lab.test/dl/archive.tar.gz": "twoParams",
	}
	for rawURL, want := range cases {
		if op := OperationForURL(ops, "GET", rawURL); op == nil || op.OperationID != want {
			t.Errorf("GET %s = %+v, want %s", rawURL, op, want)
		}
	}
	for _, rawURL := range []string{
		"https://lab.test/files/.json",  // empty capture
		"https://lab.test/v/users",      // empty capture
		"https://lab.test/dl/.gz",       // empty first capture
		"https://lab.test/files/..json", // dot capture
	} {
		if op := OperationForURL(ops, "GET", rawURL); op != nil &&
			op.OperationID != "pure" {
			t.Errorf("GET %s = %+v, want nil or the pure-param route", rawURL, op)
		}
	}

	// Renamed partial parameters collapse in the inventory and
	// share coverage as manual rows.
	spec := map[string]any{"paths": map[string]any{
		"/files/{id}.json":   map[string]any{"get": map[string]any{}},
		"/files/{name}.json": map[string]any{"get": map[string]any{}},
		"/files/{id}.xml":    map[string]any{"get": map[string]any{}},
	}}
	if got := SpecOperations(spec); len(got) != 2 {
		t.Fatalf("renamed partial ops=%+v, want 2 routes", got)
	}
	report := CoverageReport(
		[]models.Operation{
			{Method: "GET", Path: "/files/{id}.json"},
			{Method: "GET", Path: "/files/{name}.json"},
		},
		[]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			URL: "https://lab.test/files/data.json"}},
	)
	for _, row := range report {
		if row.Hits != 1 {
			t.Errorf("row %+v hits=%d, want 1 (shared route)", row.Operation, row.Hits)
		}
	}
}

// Duplicate JSON object keys are rejected, not last-wins: a
// doubled path/security declaration must not hide one of them.
func TestLaneL20261225DuplicateJSONKeysRejected(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"dup-path.json":     `{"paths":{"/users":{"get":{}},"/users":{"post":{}}}}`,
		"dup-escaped.json":  `{"paths":{"/users":{"get":{}},"\u002fusers":{"post":{}}}}`,
		"dup-security.json": `{"paths":{"/x":{"get":{"security":[],"security":[{"auth":[]}]}}}}`,
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if spec, err := LoadSpec(path); err == nil {
			t.Errorf("%s loaded as %v, want duplicate-key error", name, spec)
		}
	}
	path := filepath.Join(dir, "ok.json")
	if err := os.WriteFile(path,
		[]byte(`{"paths":{"/users":{"get":{}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSpec(path); err != nil {
		t.Errorf("valid spec rejected: %v", err)
	}
}

// Control-byte and bidi segments, raw or percent-encoded,
// match nothing and inventory nothing.
func TestLaneL20261225ControlSegmentsMatchNothing(t *testing.T) {
	ops := []models.Operation{{Method: "GET", Path: "/users/{id}", OperationID: "byId"}}
	for _, rawURL := range []string{
		"https://lab.test/users/%00",
		"https://lab.test/users/%0a",
		"https://lab.test/users/%e2%80%ae",
	} {
		if op := OperationForURL(ops, "GET", rawURL); op != nil {
			t.Errorf("GET %s covered %+v, want nil", rawURL, op)
		}
	}
	spec := map[string]any{"paths": map[string]any{
		"/users/%00":       map[string]any{"get": map[string]any{}},
		"/users/%e2%80%ae": map[string]any{"get": map[string]any{}},
		"/users/{id}":      map[string]any{"get": map[string]any{}},
	}}
	if got := SpecOperations(spec); len(got) != 1 || got[0].Path != "/users/{id}" {
		t.Fatalf("control-template ops=%+v, want only /users/{id}", got)
	}
	// Encoded slash stays inside its segment (unchanged).
	if op := OperationForURL(ops, "GET", "https://lab.test/users/a%2Fb"); op == nil {
		t.Error("encoded slash inside a param segment no longer matches")
	}
}
