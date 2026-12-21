package coverage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave19 AZ hardening: dot-segment templates, BOM specs,
// method spelling, bounded inputs, and duplicate-route
// coverage credit.

func TestWave19AZDotSegmentTemplatesSkipped(t *testing.T) {
	// A template with a dot segment can never match recorded
	// traffic (servers normalise dot segments away and the
	// matcher rejects them), so inventorying it would report
	// a permanently uncovered operation that does not exist.
	spec := map[string]any{
		"paths": map[string]any{
			"/api/../admin":     map[string]any{"get": map[string]any{"operationId": "dotdot"}},
			"/api/%2e%2e/admin": map[string]any{"get": map[string]any{"operationId": "encodedDotdot"}},
			"/api/./users":      map[string]any{"get": map[string]any{"operationId": "dot"}},
			"/api/.hidden":      map[string]any{"get": map[string]any{"operationId": "hidden"}},
			"/api/.../x":        map[string]any{"get": map[string]any{"operationId": "ellipsis"}},
			"/api/%252e%252e/x": map[string]any{"get": map[string]any{"operationId": "doubleEncoded"}},
			"/api/users/{id}":   map[string]any{"get": map[string]any{"operationId": "user"}},
		},
	}
	ops := SpecOperations(spec)
	got := map[string]bool{}
	for _, op := range ops {
		got[op.OperationID] = true
	}
	for _, want := range []string{"hidden", "ellipsis", "doubleEncoded", "user"} {
		if !got[want] {
			t.Fatalf("operation %s missing from %+v", want, ops)
		}
	}
	for _, unwanted := range []string{"dotdot", "encodedDotdot", "dot"} {
		if got[unwanted] {
			t.Fatalf("dot-segment operation %s inventoried: %+v", unwanted, ops)
		}
	}
	// Directly supplied dot-segment operations match nothing.
	direct := []models.Operation{{Method: "GET", Path: "/api/../admin", OperationID: "dotdot"}}
	if op := OperationForURL(direct, "GET", "https://api.example.test/api/../admin"); op != nil {
		t.Fatalf("dot-segment template matched %+v, want nil", *op)
	}
}

func TestWave19AZBOMSpecLoads(t *testing.T) {
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "spec.json")
	if err := os.WriteFile(jsonPath,
		[]byte("\xef\xbb\xbf{\"paths\":{\"/users\":{\"get\":{\"operationId\":\"list\"}}}}"),
		0o600); err != nil {
		t.Fatal(err)
	}
	spec, err := LoadSpec(jsonPath)
	if err != nil {
		t.Fatalf("BOM JSON spec rejected: %v", err)
	}
	if ops := SpecOperations(spec); len(ops) != 1 || ops[0].OperationID != "list" {
		t.Fatalf("BOM JSON ops = %+v, want one list operation", ops)
	}
	yamlPath := filepath.Join(dir, "spec.yaml")
	if err := os.WriteFile(yamlPath,
		[]byte("\xef\xbb\xbfpaths:\n  /users:\n    get:\n      operationId: listYaml\n"),
		0o600); err != nil {
		t.Fatal(err)
	}
	spec, err = LoadSpec(yamlPath)
	if err != nil {
		t.Fatalf("BOM YAML spec rejected: %v", err)
	}
	if ops := SpecOperations(spec); len(ops) != 1 || ops[0].OperationID != "listYaml" {
		t.Fatalf("BOM YAML ops = %+v, want one listYaml operation", ops)
	}
}

func TestWave19AZMethodFormatChars(t *testing.T) {
	// Format characters or padding around a method spelling
	// must not hide an operation from the inventory or a
	// recording from its operation.
	spec := map[string]any{
		"paths": map[string]any{
			"/users": map[string]any{
				"\u200bget\u200b": map[string]any{"operationId": "zwspMethod"},
			},
			"/items": map[string]any{
				" get\u200b ": map[string]any{"operationId": "spacedMethod"},
			},
		},
	}
	ops := SpecOperations(spec)
	if len(ops) != 2 {
		t.Fatalf("ops = %+v, want 2 inventoried operations", ops)
	}
	for _, op := range ops {
		if op.Method != "GET" {
			t.Fatalf("op method = %q, want GET (%+v)", op.Method, op)
		}
	}
	report := CoverageReport(ops, []models.Exchange{
		{IdentityLabel: "alice", Method: "\u200bget", URL: "https://api.example.test/users"},
		{IdentityLabel: "alice", Method: " GET\n", URL: "https://api.example.test/items"},
	})
	for _, entry := range report {
		if entry.Hits != 1 {
			t.Fatalf("%s hits = %d, want 1", entry.Operation.OperationID, entry.Hits)
		}
	}
}

func TestWave19AZHugeInputsBounded(t *testing.T) {
	// A directly supplied operation path beyond the spec
	// bound matches nothing, and an oversized recorded URL
	// is not scanned segment-by-segment without limit.
	hugePath := "/" + strings.Repeat("a", maxPathBytes+1)
	ops := []models.Operation{{Method: "GET", Path: hugePath, OperationID: "huge"}}
	if op := OperationForURL(ops, "GET", "https://api.example.test"+hugePath); op != nil {
		t.Fatalf("oversized operation matched %+v, want nil", *op)
	}
	paramOps := []models.Operation{{Method: "GET", Path: "/{id}", OperationID: "byID"}}
	hugeURL := "https://api.example.test/" + strings.Repeat("a", 70000)
	if op := OperationForURL(paramOps, "GET", hugeURL); op != nil {
		t.Fatalf("oversized URL matched %+v, want nil", *op)
	}
}

func TestWave19AZSanitizeLabelScanBounded(t *testing.T) {
	// Scanning stops after a bounded number of runes even
	// when they are all dropped format characters, so a
	// hostile label cannot force unbounded work. The hit
	// still counts; no label is invented from beyond the
	// bound.
	label := strings.Repeat("\u200b", 5000) + "alice"
	ops := []models.Operation{{Method: "GET", Path: "/users", OperationID: "list"}}
	report := CoverageReport(ops, []models.Exchange{
		{IdentityLabel: label, Method: "GET", URL: "https://api.example.test/users"},
	})
	if report[0].Hits != 1 {
		t.Fatalf("hits = %d, want 1", report[0].Hits)
	}
	if len(report[0].CoveredBy) != 0 {
		t.Fatalf("CoveredBy = %v, want empty (label beyond scan bound)", report[0].CoveredBy)
	}
}

func TestWave19AZDuplicateRouteCoverageCredited(t *testing.T) {
	// Rows describing the same route under renamed
	// parameters or a trailing slash are one exercised
	// route: traffic matching it covers every such row,
	// while a literal sibling stays distinct.
	ops := []models.Operation{
		{Method: "GET", Path: "/users/{id}", OperationID: "byID"},
		{Method: "GET", Path: "/users/{name}/", OperationID: "byName"},
		{Method: "GET", Path: "/users/me", OperationID: "me"},
	}
	report := CoverageReport(ops, []models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: "https://api.example.test/users/42"},
	})
	hits := map[string]int{}
	for _, entry := range report {
		hits[entry.Operation.OperationID] = entry.Hits
	}
	if hits["byID"] != 1 || hits["byName"] != 1 {
		t.Fatalf("duplicate-route hits = %v, want byID=1 byName=1", hits)
	}
	if hits["me"] != 0 {
		t.Fatalf("literal sibling hits = %d, want 0", hits["me"])
	}
}
