package coverage

import (
	"os"
	"path/filepath"
	"testing"
)

// Coverage tests for the branches the main suite does
// not reach: YAML spec loading, unparseable specs, and
// pythonStr scalar shapes.

func TestLoadSpecYAML(t *testing.T) {
	dir := t.TempDir()
	// YAML only — not valid JSON (unquoted keys), so the
	// JSON attempt fails and the YAML fallback runs.
	yamlPath := filepath.Join(dir, "spec.yaml")
	if err := os.WriteFile(yamlPath, []byte("openapi: 3.0.0\npaths:\n  /api/users:\n    get:\n      operationId: listUsers\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	spec, err := LoadSpec(yamlPath)
	if err != nil {
		t.Fatalf("YAML spec: %v", err)
	}
	ops := SpecOperations(spec)
	if len(ops) != 1 || ops[0].OperationID != "listUsers" {
		t.Fatalf("ops=%+v", ops)
	}
}

func TestLoadSpecErrors(t *testing.T) {
	dir := t.TempDir()
	// Missing file.
	if _, err := LoadSpec(filepath.Join(dir, "nope.json")); err == nil {
		t.Fatalf("missing file loaded")
	}
	// Not JSON and not YAML.
	bad := filepath.Join(dir, "bad.txt")
	if err := os.WriteFile(bad, []byte("{\n  broken: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSpec(bad); err == nil {
		t.Fatalf("garbage file loaded")
	}
	// Valid JSON but a list, not a spec mapping.
	list := filepath.Join(dir, "list.json")
	if err := os.WriteFile(list, []byte(`[1, 2]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSpec(list); err == nil {
		t.Fatalf("list spec loaded")
	}
	// Valid JSON mapping with no paths object.
	nopaths := filepath.Join(dir, "nopaths.json")
	if err := os.WriteFile(nopaths, []byte(`{"openapi": "3.0.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSpec(nopaths); err == nil {
		t.Fatalf("spec without paths loaded")
	}
	// JSON null: spec stays nil.
	nullPath := filepath.Join(dir, "null.json")
	if err := os.WriteFile(nullPath, []byte(`null`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSpec(nullPath); err == nil {
		t.Fatalf("null spec loaded")
	}
}

func TestPythonStrShapes(t *testing.T) {
	if got := pythonStr(nil, "def"); got != "def" {
		t.Fatalf("nil: %q", got)
	}
	if got := pythonStr("listUsers", ""); got != "listUsers" {
		t.Fatalf("string: %q", got)
	}
	if got := pythonStr(true, ""); got != "True" {
		t.Fatalf("true: %q", got)
	}
	if got := pythonStr(false, ""); got != "False" {
		t.Fatalf("false: %q", got)
	}
	// Any other scalar falls back to %v.
	if got := pythonStr(42.5, ""); got != "42.5" {
		t.Fatalf("float: %q", got)
	}
}

func TestSpecOperationsSkipsNonMaps(t *testing.T) {
	spec := map[string]any{
		"paths": map[string]any{
			"/api/users": "not a map",
			"/api/items": map[string]any{
				"get":    map[string]any{"operationId": "listItems"},
				"delete": "not a map either",
				"trace":  map[string]any{"operationId": "traceItems"},
			},
		},
	}
	ops := SpecOperations(spec)
	// Only the real get operation survives; trace is not
	// in Methods, delete is not a map.
	if len(ops) != 1 || ops[0].Method != "GET" || ops[0].Path != "/api/items" {
		t.Fatalf("ops=%+v", ops)
	}
	// Operation without an operationId gets "".
	if ops[0].OperationID != "listItems" {
		t.Fatalf("operationId=%q", ops[0].OperationID)
	}
}

func TestSpecOperationsNoPaths(t *testing.T) {
	if got := SpecOperations(map[string]any{}); len(got) != 0 {
		t.Fatalf("ops=%+v", got)
	}
	if got := SpecOperations(map[string]any{"paths": "not a map"}); len(got) != 0 {
		t.Fatalf("ops=%+v", got)
	}
}

// Coverage hardening (2026-12-12 extra): pythonStr bool
// shapes, Python str() spelling.
func TestPythonStrBoolShapes(t *testing.T) {
	if got := pythonStr(true, ""); got != "True" {
		t.Fatalf("pythonStr(true) = %q", got)
	}
	if got := pythonStr(false, ""); got != "False" {
		t.Fatalf("pythonStr(false) = %q", got)
	}
}
