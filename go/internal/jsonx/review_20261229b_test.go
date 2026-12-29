package jsonx

import "testing"

// Review 2026-12-29 second pass: an Object nested in a
// hand-built struct field fell through to encoding/json
// and rendered its exported struct fields
// ({"Keys":[...],"Values":{...}}) instead of the object
// — the same leak fixed for typed containers, one shape
// over. A plain struct still renders by its json tags
// (positive control).
func TestReview20261229bObjectInStructField(t *testing.T) {
	type envelope struct {
		Name string  `json:"name"`
		Data *Object `json:"data"`
	}
	obj := &Object{Keys: []string{"b", "a"},
		Values: map[string]any{"a": 1, "b": 2}}
	if got := Dumps(envelope{"x", obj}); got != `{"name": "x", "data": {"b": 2, "a": 1}}` {
		t.Errorf("Dumps(struct{*Object}) = %s", got)
	}
	raw, err := Canonical(envelope{"x", obj})
	if err != nil || string(raw) != `{"data":{"a":1,"b":2},"name":"x"}` {
		t.Errorf("Canonical(struct{*Object}) = %s, %v", raw, err)
	}
	if got := Dumps(&envelope{"x", obj}); got != `{"name": "x", "data": {"b": 2, "a": 1}}` {
		t.Errorf("Dumps(*struct{*Object}) = %s", got)
	}
	// Positive control: a plain struct renders by tags.
	type plain struct {
		Name string `json:"name"`
		N    int    `json:"n"`
	}
	if got := Dumps(plain{"x", 3}); got != `{"name": "x", "n": 3}` {
		t.Errorf("Dumps(plain struct) = %s", got)
	}
	raw, err = Canonical(plain{"x", 3})
	if err != nil || string(raw) != `{"n":3,"name":"x"}` {
		t.Errorf("Canonical(plain struct) = %s, %v", raw, err)
	}
}
