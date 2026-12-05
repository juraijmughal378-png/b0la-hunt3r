package jsonx

import (
	"encoding/json"
	"testing"
)

// Tests for the ordered-JSON helper: key order is preserved on
// parse, numbers keep their literal form, Canonical sorts keys
// with compact separators, and Dumps matches Python's json.dumps
// default separators.

func TestParsePreservesKeyOrder(t *testing.T) {
	v, err := Parse([]byte(`{"z": 1, "a": 2, "m": {"b": 1, "a": 2}}`))
	if err != nil {
		t.Fatal(err)
	}
	obj, ok := v.(*Object)
	if !ok {
		t.Fatalf("parsed %T, want *Object", v)
	}
	want := []string{"z", "a", "m"}
	if len(obj.Keys) != len(want) {
		t.Fatalf("keys = %v, want %v", obj.Keys, want)
	}
	for i, k := range want {
		if obj.Keys[i] != k {
			t.Fatalf("keys = %v, want %v", obj.Keys, want)
		}
	}
	nested, ok := obj.Values["m"].(*Object)
	if !ok {
		t.Fatalf("nested %T, want *Object", obj.Values["m"])
	}
	if len(nested.Keys) != 2 || nested.Keys[0] != "b" || nested.Keys[1] != "a" {
		t.Fatalf("nested keys = %v, want [b a]", nested.Keys)
	}
}

func TestParseKeepsNumbersLiteral(t *testing.T) {
	v, err := Parse([]byte(`{"int": 42, "float": 7.0, "exp": 1e3}`))
	if err != nil {
		t.Fatal(err)
	}
	obj := v.(*Object)
	for _, want := range [][2]string{{"int", "42"}, {"float", "7.0"}, {"exp", "1e3"}} {
		num, ok := obj.Values[want[0]].(json.Number)
		if !ok {
			t.Fatalf("%s = %T, want json.Number", want[0], obj.Values[want[0]])
		}
		if num.String() != want[1] {
			t.Fatalf("%s = %q, want %q", want[0], num.String(), want[1])
		}
	}
}

func TestParseScalarsAndArrays(t *testing.T) {
	v, err := Parse([]byte(`[1, "two", true, null]`))
	if err != nil {
		t.Fatal(err)
	}
	arr, ok := v.([]any)
	if !ok {
		t.Fatalf("parsed %T, want []any", v)
	}
	if len(arr) != 4 {
		t.Fatalf("len = %d, want 4", len(arr))
	}
	if arr[0].(json.Number).String() != "1" || arr[1] != "two" || arr[2] != true || arr[3] != nil {
		t.Fatalf("array = %v, want [1 two true nil]", arr)
	}
}

func TestParseRejectsBadJSON(t *testing.T) {
	if _, err := Parse([]byte(`{"a": }`)); err == nil {
		t.Fatal("expected an error for malformed JSON, got none")
	}
	if _, err := Parse([]byte(``)); err == nil {
		t.Fatal("expected an error for empty input, got none")
	}
}

func TestCanonicalSortsKeysCompact(t *testing.T) {
	v, err := Parse([]byte(`{"z": 1, "a": {"d": 4, "b": 2}, "m": [3, 2]}`))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	// Matches Python json.dumps(sort_keys=True, separators=(",", ":")).
	if string(out) != `{"a":{"b":2,"d":4},"m":[3,2],"z":1}` {
		t.Fatalf("canonical = %s, want sorted compact JSON", out)
	}
}

func TestDumpsMatchesPythonDefaultSeparators(t *testing.T) {
	v, err := Parse([]byte(`{"z": 1, "a": {"b": 2}, "m": [3, 4]}`))
	if err != nil {
		t.Fatal(err)
	}
	// Matches Python json.dumps with default separators, keeping
	// document key order.
	if got := Dumps(v); got != `{"z": 1, "a": {"b": 2}, "m": [3, 4]}` {
		t.Fatalf("dumps = %s, want Python-style output", got)
	}
}

func TestDumpsScalars(t *testing.T) {
	cases := map[string]string{
		`null`:   "null",
		`true`:   "true",
		`false`:  "false",
		`"a\"b"`: `"a\"b"`,
		`42`:     "42",
		`7.0`:    "7.0",
	}
	for input, want := range cases {
		v, err := Parse([]byte(input))
		if err != nil {
			t.Fatal(err)
		}
		if got := Dumps(v); got != want {
			t.Fatalf("dumps(%s) = %s, want %s", input, got, want)
		}
	}
}
