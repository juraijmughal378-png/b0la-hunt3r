package coverage

// Review 2026-12-28c (wave AO third pass): an operation
// declared with an empty value — YAML `get:` with nothing
// under it, or JSON `"get": null` — vanished from the
// inventory. SpecOperations required the operation value
// to be a map and skipped anything else, so the declared
// operation was neither covered nor reported uncovered,
// shrinking the coverage denominator. A null operation
// value declares the operation with no fields (no
// operationId, no servers override); it is not the same
// as a non-map value such as a string, which declares
// nothing recognisable and stays skipped.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestReview20261228cNullOperationInventoried(t *testing.T) {
	// YAML form: `get:` with no body parses to a null
	// operation value.
	dir := t.TempDir()
	path := filepath.Join(dir, "spec.yaml")
	content := "openapi: 3.0.0\n" +
		"paths:\n" +
		"  /users:\n" +
		"    get:\n" +
		"    post: {}\n" +
		"    put:\n" +
		"      operationId: replaceUsers\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	spec, err := LoadSpec(path)
	if err != nil {
		t.Fatalf("LoadSpec: %v", err)
	}
	ops := SpecOperations(spec)
	if len(ops) != 3 {
		t.Fatalf("ops=%+v, want GET, POST and PUT /users", ops)
	}
	if op := OperationForURL(ops, "GET", "https://lab.test/users"); op == nil ||
		op.Method != "GET" || op.Path != "/users" || op.OperationID != "" {
		t.Errorf("null-declared GET matched %+v, want GET /users with no operationId", op)
	}
	report := CoverageReport(ops, []models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: "https://lab.test/users"},
	})
	hits := 0
	for _, row := range report {
		hits += row.Hits
		if row.Operation.Method == "GET" &&
			(row.Hits != 1 || len(row.CoveredBy) != 1 || row.CoveredBy[0] != "alice") {
			t.Errorf("GET row=%+v, want 1 hit by alice", row)
		}
	}
	if hits != 1 {
		t.Errorf("total hits=%d, want 1", hits)
	}
	if uncovered := UncoveredOperations(ops, nil); len(uncovered) != 3 {
		t.Errorf("uncovered=%+v, want all 3 operations reported", uncovered)
	}

	// JSON form, under a server prefix: the null operation
	// carries no servers override, so it inherits the
	// top-level prefix like an empty-map operation does.
	ops = SpecOperations(map[string]any{
		"servers": []any{map[string]any{"url": "https://lab.test/api"}},
		"paths": map[string]any{
			"/users": map[string]any{"get": nil, "delete": nil},
		},
	})
	if len(ops) != 2 || ops[0].Path != "/api/users" || ops[1].Path != "/api/users" {
		t.Fatalf("prefixed null ops=%+v, want DELETE and GET /api/users", ops)
	}
	if op := OperationForURL(ops, "GET", "https://lab.test/api/users"); op == nil {
		t.Error("prefixed traffic did not cover null-declared GET")
	}
	if op := OperationForURL(ops, "GET", "https://lab.test/users"); op != nil {
		t.Errorf("bare-path traffic covered %+v, want nil", op)
	}
}

// Positive controls: an empty-map operation still
// inventories, a non-map non-null operation value still
// declares nothing, a null value under a non-method key
// invents no operation, and ordinary accounting is
// unchanged.
func TestReview20261228cNullOperationControls(t *testing.T) {
	ops := SpecOperations(map[string]any{
		"paths": map[string]any{
			"/items": map[string]any{
				"get":    map[string]any{"operationId": "listItems"},
				"delete": "not a map either",
				"trace":  nil,
			},
			"/broken": "not a map",
		},
	})
	if len(ops) != 1 || ops[0].Method != "GET" ||
		ops[0].Path != "/items" || ops[0].OperationID != "listItems" {
		t.Fatalf("ops=%+v, want only GET /items listItems", ops)
	}
	report := CoverageReport(ops, []models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: "https://lab.test/items"},
		{IdentityLabel: "bob", Method: "DELETE", URL: "https://lab.test/items"},
	})
	if len(report) != 1 || report[0].Hits != 1 {
		t.Errorf("report=%+v, want 1 hit on GET /items", report)
	}
}
