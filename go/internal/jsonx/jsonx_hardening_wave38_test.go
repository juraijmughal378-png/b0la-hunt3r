package jsonx

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"unicode/utf8"
)

// Hardening wave 38: parser/renderer edges — escaped duplicate
// keys, surrogates, nil/cyclic hand-built values, invalid
// hand-built numbers. A panic or invalid-JSON render here
// corrupts every downstream consumer.

// A key spelled with a unicode escape is the same key: it must
// dedupe against the plain spelling (last value wins, first
// position kept), while case variants stay distinct keys.
func TestWave38EscapedDuplicateAndCaseVariantKeys(t *testing.T) {
	doc := "{\"a\":1,\"A\":2,\"\\u0061\":3,\"b\":4}"
	v, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	obj := v.(*Object)
	if strings.Join(obj.Keys, ",") != "a,A,b" {
		t.Fatalf("keys = %v, want [a A b]", obj.Keys)
	}
	if got := Dumps(v); got != `{"a": 3, "A": 2, "b": 4}` {
		t.Fatalf("Dumps = %s", got)
	}
	out, err := Canonical(v)
	if err != nil || string(out) != `{"A":2,"a":3,"b":4}` {
		t.Fatalf("Canonical = %s, %v", out, err)
	}
}

// Paired surrogates decode to the astral character; a lone
// surrogate must not panic or emit invalid UTF-8 — the render
// stays re-parseable and deterministic.
func TestWave38SurrogatesAndEscapes(t *testing.T) {
	doc := "{\"emoji\":\"\\ud83d\\ude00\",\"lone\":\"\\ud800x\",\"rev\":\"\\udc00\",\"esc\":\"a\\/b\\bc\"}"
	v, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	obj := v.(*Object)
	if obj.Values["emoji"] != "\U0001F600" {
		t.Fatalf("emoji = %q", obj.Values["emoji"])
	}
	for _, key := range []string{"lone", "rev"} {
		s, _ := obj.Values[key].(string)
		if !utf8.ValidString(s) {
			t.Fatalf("%s = %q, want valid UTF-8", key, s)
		}
	}
	if obj.Values["esc"] != "a/b\bc" {
		t.Fatalf("esc = %q", obj.Values["esc"])
	}
	for i := 0; i < 20; i++ {
		out, err := Canonical(v)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(out); err != nil {
			t.Fatalf("Canonical output not re-parseable: %s (%v)", out, err)
		}
		if _, err := Parse([]byte(Dumps(v))); err != nil {
			t.Fatalf("Dumps output not re-parseable: %s (%v)", Dumps(v), err)
		}
	}
}

// Trailing garbage of every shape errors; huge-exponent and
// long-digit literals keep their exact form.
func TestWave38TrailingGarbageAndHugeNumbers(t *testing.T) {
	for _, doc := range []string{"{}]", "{} }", "[]extra", "{}\x00", "1e5 2", `"x"0`, "truex", "nulll", "[1]]"} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", doc)
		}
	}
	for _, lit := range []string{"1e999999999999999999", "0." + strings.Repeat("0", 5000) + "1", strings.Repeat("9", 5000)} {
		v, err := Parse([]byte(lit))
		if err != nil {
			t.Fatalf("Parse(huge %q...): %v", lit[:12], err)
		}
		if Dumps(v) != lit {
			t.Fatalf("Dumps changed huge literal (len %d)", len(Dumps(v)))
		}
		out, err := Canonical(v)
		if err != nil || string(out) != lit {
			t.Fatalf("Canonical huge literal err=%v len=%d", err, len(out))
		}
	}
}

// Hand-built values must not panic the renderers: a nil *Object
// renders as null, duplicate Keys render once, and values that
// cannot be JSON (NaN, func, invalid Number) render as null in
// Dumps instead of emitting invalid JSON; Canonical errors.
func TestWave38HandBuiltValuesDoNotPanicOrEmitInvalid(t *testing.T) {
	var nilObj *Object
	if got := Dumps(nilObj); got != "null" {
		t.Fatalf("Dumps(nil *Object) = %q, want null", got)
	}
	if out, err := Canonical(nilObj); err != nil || string(out) != "null" {
		t.Fatalf("Canonical(nil *Object) = %s, %v", out, err)
	}
	if got := Dumps([]any{nilObj, 1}); got != "[null, 1]" {
		t.Fatalf("Dumps([nilObj 1]) = %q", got)
	}
	dup := &Object{Keys: []string{"a", "a", "b"}, Values: map[string]any{"a": json.Number("1"), "b": json.Number("2"), "extra": json.Number("3")}}
	if got := Dumps(dup); got != `{"a": 1, "b": 2}` {
		t.Fatalf("Dumps(dup keys) = %q", got)
	}
	for _, bad := range []any{math.NaN(), math.Inf(1), func() {}, json.Number("not-a-number"), json.Number("")} {
		got := Dumps([]any{bad})
		if _, err := Parse([]byte(got)); err != nil {
			t.Fatalf("Dumps(%T) = %q, not valid JSON: %v", bad, got, err)
		}
	}
	if _, err := Canonical(json.Number("not-a-number")); err == nil {
		t.Fatal("Canonical(invalid Number) succeeded, want error")
	}
}

// Cyclic hand-built structures terminate: Canonical errors and
// Dumps returns bounded, valid JSON instead of recursing until
// the stack dies.
func TestWave38CyclicValuesTerminate(t *testing.T) {
	obj := &Object{Keys: []string{"self"}, Values: map[string]any{}}
	obj.Values["self"] = obj
	if _, err := Canonical(obj); err == nil {
		t.Fatal("Canonical(cyclic object) succeeded, want error")
	}
	got := Dumps(obj)
	if len(got) > 100000 {
		t.Fatalf("Dumps(cyclic) unbounded: %d bytes", len(got))
	}
	// Bounded and balanced (deeper than Parse's own cap, so
	// re-parsing is not the check — termination is).
	if !strings.HasPrefix(got, `{"self": {"self":`) || !strings.HasSuffix(got, "}}") {
		t.Fatalf("Dumps(cyclic) malformed: %.40q...%q", got, got[len(got)-10:])
	}
	arr := make([]any, 1)
	arr[0] = arr
	if _, err := Canonical(arr); err == nil {
		t.Fatal("Canonical(cyclic slice) succeeded, want error")
	}
	if got := Dumps(arr); len(got) > 100000 {
		t.Fatalf("Dumps(cyclic slice) unbounded: %d bytes", len(got))
	}
	// A shared (DAG) sub-object is not a cycle and still renders.
	shared := &Object{Keys: []string{"x"}, Values: map[string]any{"x": json.Number("1")}}
	if got := Dumps([]any{shared, shared}); got != `[{"x": 1}, {"x": 1}]` {
		t.Fatalf("Dumps(shared) = %q", got)
	}
}
