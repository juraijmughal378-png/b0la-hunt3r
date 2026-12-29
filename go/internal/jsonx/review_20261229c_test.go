package jsonx

import (
	"reflect"
	"testing"
)

// Review 2026-12-29 third pass: duplicate JSON keys in a
// hand-built struct ignored encoding/json dominance — an
// embedded field overwrote the outer field of the same
// name, and two same-level fields with one tag both
// rendered (last wins) instead of both being dropped.
// A plain embedded struct still flattens (control).
func TestReview20261229cDuplicateStructKeysDominance(t *testing.T) {
	type Inner struct {
		Name string `json:"name"`
		City string `json:"city"`
	}
	type outer struct {
		Name string `json:"name"`
		Inner
	}
	v := outer{Name: "outer", Inner: Inner{Name: "inner", City: "x"}}
	if got := Dumps(v); got != `{"name": "outer", "city": "x"}` {
		t.Errorf("Dumps(outer-over-embedded) = %s", got)
	}
	raw, err := Canonical(v)
	if err != nil || string(raw) != `{"city":"x","name":"outer"}` {
		t.Errorf("Canonical(outer-over-embedded) = %s, %v", raw, err)
	}
	// Built via StructOf: a literal duplicate tag trips
	// go vet's structtag check, which is the point here.
	dupType := reflect.StructOf([]reflect.StructField{
		{Name: "A", Type: reflect.TypeOf(""), Tag: `json:"name"`},
		{Name: "B", Type: reflect.TypeOf(""), Tag: `json:"name"`},
		{Name: "C", Type: reflect.TypeOf(""), Tag: `json:"city"`},
	})
	dup := reflect.New(dupType).Elem()
	dup.Field(0).SetString("a")
	dup.Field(1).SetString("b")
	dup.Field(2).SetString("x")
	if got := Dumps(dup.Interface()); got != `{"city": "x"}` {
		t.Errorf("Dumps(same-level duplicate) = %s", got)
	}
	// Positive control: plain embedding still flattens.
	type plain struct {
		Inner
		Age int `json:"age"`
	}
	if got := Dumps(plain{Inner{"n", "x"}, 3}); got != `{"name": "n", "city": "x", "age": 3}` {
		t.Errorf("Dumps(plain embedded) = %s", got)
	}
}
