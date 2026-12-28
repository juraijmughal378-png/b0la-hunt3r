package jsonx

import "testing"

// Review 2026-12-28b wave AZ: a typed container of
// *Object must render the objects, not their exported
// struct fields (Keys/Values) via encoding/json.
func TestReview20261228bTypedObjectContainers(t *testing.T) {
	obj := &Object{Keys: []string{"b", "a"},
		Values: map[string]any{"a": 1, "b": 2}}
	if got := Dumps([]*Object{obj}); got != `[{"b": 2, "a": 1}]` {
		t.Errorf("Dumps([]*Object) = %s", got)
	}
	if got := Dumps(map[string]*Object{"x": obj}); got != `{"x": {"b": 2, "a": 1}}` {
		t.Errorf("Dumps(map[string]*Object) = %s", got)
	}
	raw, err := Canonical([]*Object{obj})
	if err != nil || string(raw) != `[{"a":1,"b":2}]` {
		t.Errorf("Canonical([]*Object) = %s, %v", raw, err)
	}
	// Positive controls: typed scalars and nil slice.
	if got := Dumps([]string{"a", "b"}); got != `["a", "b"]` {
		t.Errorf("Dumps([]string) = %s", got)
	}
	if got := Dumps([]*Object(nil)); got != "null" {
		t.Errorf("Dumps(nil []*Object) = %s", got)
	}
}
