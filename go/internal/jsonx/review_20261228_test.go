package jsonx

import "testing"

// Review 2026-12-28 wave S: Dumps promises Python
// default separators; a plain map (which Canonical
// already handles) must not fall through to compact
// encoding/json output, nested or top-level.
func TestReview20261228DumpsPlainMap(t *testing.T) {
	if got := Dumps(map[string]any{"b": 2, "a": 1}); got != `{"a": 1, "b": 2}` {
		t.Errorf("Dumps(map) = %s", got)
	}
	if got := Dumps([]any{map[string]any{"a": 1}}); got != `[{"a": 1}]` {
		t.Errorf("Dumps(nested map) = %s", got)
	}
	if got := Dumps(map[string]any(nil)); got != "null" {
		t.Errorf("Dumps(nil map) = %s", got)
	}
	// Positive control: parsed documents unchanged.
	v, err := Parse([]byte(`{"b": 2, "a": [1, 2]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := Dumps(v); got != `{"b": 2, "a": [1, 2]}` {
		t.Errorf("Dumps(parsed) = %s", got)
	}
}

// Review 2026-12-28 wave V: Dumps promises Python
// default separators, but hand-built non-[]any /
// non-map[string]any containers fell through to
// compact encoding/json output.
func TestReview20261228DumpsTypedContainers(t *testing.T) {
	if got := Dumps([]string{"a", "b"}); got != `["a", "b"]` {
		t.Errorf("Dumps([]string) = %s", got)
	}
	if got := Dumps(map[string]int{"b": 2, "a": 1}); got != `{"a": 1, "b": 2}` {
		t.Errorf("Dumps(map[string]int) = %s", got)
	}
	if got := Dumps([]any{[]int{1, 2}}); got != `[[1, 2]]` {
		t.Errorf("Dumps(nested []int) = %s", got)
	}
	// Positive controls: scalars and parsed docs.
	if got := Dumps(42); got != "42" {
		t.Errorf("Dumps(42) = %s", got)
	}
	v, err := Parse([]byte(`{"b": 2, "a": [1, 2]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := Dumps(v); got != `{"b": 2, "a": [1, 2]}` {
		t.Errorf("Dumps(parsed) = %s", got)
	}
}
