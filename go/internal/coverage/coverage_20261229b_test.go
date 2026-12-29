package coverage

// Second pass 2026-12-29 (lane AL): duplicate keys via
// YAML anchors. The YAML parser rejects a plain repeated
// mapping key, but a key anchored once and repeated by
// alias (? &k paths / ? *k) slipped past that check and
// decoded last-wins, so the first declaration (a whole
// paths object, a route, or a method) vanished from the
// inventory with no error — the same ambiguity the JSON
// duplicate-key check already refuses.

import (
	"os"
	"path/filepath"
	"testing"
)

func loadSpec20261229b(t *testing.T, body string) (map[string]any, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "spec.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadSpec(path)
}

func TestLaneAL20261229bYAMLAnchoredDuplicateKeysRefused(t *testing.T) {
	for name, body := range map[string]string{
		"top-level paths": "? &k paths\n" +
			": {/a: {get: {operationId: first}}}\n" +
			"? *k\n" +
			": {/b: {get: {operationId: second}}}\n",
		"nested route": "paths:\n" +
			"  ? &k /a\n" +
			"  : {get: {operationId: first}}\n" +
			"  ? *k\n" +
			"  : {get: {operationId: second}}\n",
		"method": "paths:\n" +
			"  /a:\n" +
			"    ? &m get\n" +
			"    : {operationId: first}\n" +
			"    ? *m\n" +
			"    : {operationId: second}\n",
		"plain then alias": "paths: {/a: {get: {operationId: first}}}\n" +
			"? &k paths\n" +
			": {/b: {get: {operationId: second}}}\n",
	} {
		if spec, err := loadSpec20261229b(t, body); err == nil {
			t.Errorf("%s: anchored duplicate key accepted, ops=%v", name, SpecOperations(spec))
		}
	}
}

func TestLaneAL20261229bYAMLAnchorControlsStillLoad(t *testing.T) {
	// Anchored VALUE reused for two distinct routes is
	// legitimate YAML and must keep inventorying both.
	spec, err := loadSpec20261229b(t,
		"paths:\n"+
			"  /a: &item {get: {operationId: shared}}\n"+
			"  /b: *item\n")
	if err != nil {
		t.Fatalf("anchored value reuse refused: %v", err)
	}
	if ops := SpecOperations(spec); len(ops) != 2 {
		t.Errorf("anchored value reuse ops=%v, want 2", ops)
	}
	// Merge key adding a distinct route stays allowed.
	spec, err = loadSpec20261229b(t,
		"base: &b\n"+
			"  /a: {get: {operationId: first}}\n"+
			"paths:\n"+
			"  <<: *b\n"+
			"  /b: {get: {operationId: second}}\n")
	if err != nil {
		t.Fatalf("merge-key spec refused: %v", err)
	}
	if ops := SpecOperations(spec); len(ops) != 2 {
		t.Errorf("merge-key ops=%v, want 2", ops)
	}
	// Anchored key used once is fine.
	spec, err = loadSpec20261229b(t,
		"? &k paths\n: {/a: {get: {operationId: only}}}\n")
	if err != nil {
		t.Fatalf("single anchored key refused: %v", err)
	}
	if ops := SpecOperations(spec); len(ops) != 1 || ops[0].OperationID != "only" {
		t.Errorf("single anchored key ops=%v, want [only]", ops)
	}
}
