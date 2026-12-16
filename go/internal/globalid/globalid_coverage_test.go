package globalid

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestScanQueryNumericAndListVariableShapes(t *testing.T) {
	refs := ScanQuery(`query { node(id: 42) { id } user(userId: 7) { id } feed(cursor: 9) { id } }`)
	if len(refs) != 2 || refs[0].Value != "42" || !refs[0].IsNodeField || refs[1].Value != "7" {
		t.Fatalf("numeric refs: %+v", refs)
	}
	// Escaped quote inside a literal does not end it early,
	// and a bad escape falls back to the raw inner text.
	refs = ScanQuery(`query { node(id: "VXNlcjo0Mg==") { id } }`)
	if len(refs) != 1 || !refs[0].IsGlobal {
		t.Fatalf("literal ref: %+v", refs)
	}
	if got := unquote(`bad\qescape`); got != `bad\qescape` {
		t.Fatalf("unquote fallback: %q", got)
	}
	// Duplicate references collapse.
	refs = ScanQuery(`query { node(id: "VXNlcjo0Mg==") { id } node(id: "VXNlcjo0Mg==") { id } }`)
	if len(refs) != 1 {
		t.Fatalf("dedupe: %+v", refs)
	}
	// Oversized query is truncated, never a hang/panic.
	_ = ScanQuery(strings.Repeat("query { node(id: 1) { id } } ", 100000))
}

func TestCollectFromVariablesNumericShapes(t *testing.T) {
	vars := map[string]any{
		"id":     json.Number("42"),
		"userId": float64(7),
		"page":   float64(2),
		"empty":  "",
		"nested": []any{map[string]any{"ref": "VXNlcjo0Mg=="}},
	}
	refs := CollectFromVariables(vars)
	var paths []string
	for _, r := range refs {
		paths = append(paths, r.Path+"="+r.Value)
	}
	want := "variables.id=42,variables.nested[0].ref=VXNlcjo0Mg==,variables.userId=7"
	if strings.Join(paths, ",") != want {
		t.Fatalf("paths=%v want %s", paths, want)
	}
	if itoa(0) != "0" || itoa(123) != "123" {
		t.Fatalf("itoa broken")
	}
}

func TestScanBodyUnresolvedVariableAndPersistedShape(t *testing.T) {
	// $variable with no variables object: unresolved ref
	// is reported, not dropped or invented.
	refs := ScanBody(`{"query":"query($id: ID!) { node(id: $id) { id } }","variables":{}}`)
	if len(refs) != 1 || refs[0].Variable != "id" || refs[0].Value != "" || !refs[0].IsNodeField {
		t.Fatalf("unresolved: %+v", refs)
	}
	// Envelope with neither query nor variables: nothing.
	if refs := ScanBody(`{"extensions":{"persistedQuery":{"sha256Hash":"abc"}}}`); len(refs) != 0 {
		t.Fatalf("persisted-only: %+v", refs)
	}
	// A batch with a non-object element is not a GraphQL
	// batch this scanner will guess at.
	if refs := ScanBody(`[{"query":"{ node(id: 1) { id } }"},42]`); len(refs) != 0 {
		t.Fatalf("mixed batch: %+v", refs)
	}
}

func TestGenerateSwapsConfusionOnlyAndInvalidVictim(t *testing.T) {
	cands := GenerateSwaps("VXNlcjo0Mg==", "", []string{"Order"})
	if len(cands) != 1 || !cands[0].TypeConfusion {
		t.Fatalf("confusion-only: %+v", cands)
	}
	if cands := GenerateSwaps("VXNlcjo0Mg==", "not a local id", nil); len(cands) != 0 {
		t.Fatalf("invalid victim minted: %+v", cands)
	}
	// UUID victim differing only by case is the same object.
	orig, _ := Encode("User", "550e8400-e29b-41d4-a716-446655440000", AlphabetStd, true)
	if cands := GenerateSwaps(orig, "550E8400-E29B-41D4-A716-446655440000", nil); len(cands) != 0 {
		t.Fatalf("uuid case twin swapped: %+v", cands)
	}
}
