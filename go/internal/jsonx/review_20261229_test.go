package jsonx

import "testing"

// Review 2026-12-29: a non-pointer Object value is the
// same ordered object as *Object, but both renderers
// fell through to encoding/json and emitted the exported
// struct fields ({"Keys":[...],"Values":{...}}) instead
// of the object itself — top-level, nested, and inside
// typed containers alike.
func TestReview20261229ObjectValueRendering(t *testing.T) {
	obj := Object{Keys: []string{"b", "a"},
		Values: map[string]any{"a": 1, "b": 2}}
	if got := Dumps(obj); got != `{"b": 2, "a": 1}` {
		t.Errorf("Dumps(Object) = %s", got)
	}
	if got := Dumps([]any{obj}); got != `[{"b": 2, "a": 1}]` {
		t.Errorf("Dumps([]any{Object}) = %s", got)
	}
	if got := Dumps([]Object{obj}); got != `[{"b": 2, "a": 1}]` {
		t.Errorf("Dumps([]Object) = %s", got)
	}
	if got := Dumps(map[string]Object{"x": obj}); got != `{"x": {"b": 2, "a": 1}}` {
		t.Errorf("Dumps(map[string]Object) = %s", got)
	}
	raw, err := Canonical(obj)
	if err != nil || string(raw) != `{"a":1,"b":2}` {
		t.Errorf("Canonical(Object) = %s, %v", raw, err)
	}
	raw, err = Canonical([]Object{obj})
	if err != nil || string(raw) != `[{"a":1,"b":2}]` {
		t.Errorf("Canonical([]Object) = %s, %v", raw, err)
	}
	// Positive control: the pointer form is unchanged.
	if got := Dumps(&obj); got != `{"b": 2, "a": 1}` {
		t.Errorf("Dumps(*Object) = %s", got)
	}
}
