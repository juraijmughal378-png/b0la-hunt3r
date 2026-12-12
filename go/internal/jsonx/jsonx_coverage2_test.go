package jsonx

import (
	"encoding/json"
	"testing"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were parseValue's error paths
// (truncated documents, stray delimiters), Canonical's
// encode-error path, and writePythonJSON's default
// branch (a plain Go value, not a parsed JSON value).
// One branch stays uncovered by design and is noted
// here, not faked: parseValue's non-string object key
// — the JSON token stream only ever yields string keys
// there, so the check is defensive only.
func TestParseErrors(t *testing.T) {
	bad := []string{
		"",        // no token at all
		"{",       // truncated object
		"[1,",     // truncated array
		`{"a": }`, // missing value
		"}",       // stray closing delimiter
		"]",       // stray closing delimiter
		`{"a": 1`, // missing closing brace
		`[1, 2`,   // missing closing bracket
	}
	for _, doc := range bad {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("Parse(%q) must fail", doc)
		}
	}
}

func TestParsePreservesOrderAndNumbers(t *testing.T) {
	v, err := Parse([]byte(`{"b": 1, "a": 2.5, "c": true, "d": null, "e": [1, "x"]}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	obj, ok := v.(*Object)
	if !ok {
		t.Fatalf("top level is %T, want *Object", v)
	}
	wantKeys := []string{"b", "a", "c", "d", "e"}
	for i, k := range wantKeys {
		if obj.Keys[i] != k {
			t.Fatalf("keys = %v, want %v", obj.Keys, wantKeys)
		}
	}
	if n, ok := obj.Values["a"].(json.Number); !ok || n.String() != "2.5" {
		t.Fatalf("float kept as %T %v", obj.Values["a"], obj.Values["a"])
	}
}

func TestCanonicalEncodeError(t *testing.T) {
	// A func value cannot be marshalled by
	// encoding/json — Canonical must surface the error.
	if _, err := Canonical(func() {}); err == nil {
		t.Fatalf("Canonical(func) must fail")
	}
	if _, err := Canonical(make(chan int)); err == nil {
		t.Fatalf("Canonical(chan) must fail")
	}
}

func TestDumpsPlainGoValues(t *testing.T) {
	// writePythonJSON's default branch: values that did
	// not come from Parse (plain Go ints/floats).
	if got := Dumps(42); got != "42" {
		t.Fatalf("Dumps(42) = %q", got)
	}
	if got := Dumps(2.5); got != "2.5" {
		t.Fatalf("Dumps(2.5) = %q", got)
	}
	if got := Dumps(false); got != "false" {
		t.Fatalf("Dumps(false) = %q", got)
	}
	if got := Dumps(nil); got != "null" {
		t.Fatalf("Dumps(nil) = %q", got)
	}
}

func TestCanonicalSortsKeys(t *testing.T) {
	v, err := Parse([]byte(`{"b": 1, "a": 2}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	out, err := Canonical(v)
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	if string(out) != `{"a":2,"b":1}` {
		t.Fatalf("Canonical = %s, want {\"a\":2,\"b\":1}", out)
	}
	// Dumps preserves document order instead.
	if got := Dumps(v); got != `{"b": 1, "a": 2}` {
		t.Fatalf("Dumps = %q", got)
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were parseValue's truncated-key
// error and its unexpected-delimiter default. The
// non-string-key branch stays uncovered by design:
// a JSON token stream only ever yields string keys,
// so there is no honest input that reaches it.
func TestParseValueTruncatedAndDelimiter(t *testing.T) {
	if _, err := Parse([]byte(`{"a": 1, `)); err == nil {
		t.Fatalf("truncated key must error")
	}
	if _, err := Parse([]byte(`{"a": `)); err == nil {
		t.Fatalf("truncated value must error")
	}
	if _, err := Parse([]byte(`[1, 2`)); err == nil {
		t.Fatalf("truncated array must error")
	}
	// parseValue's default branch (an unexpected
	// delimiter as a value) is unreachable by design:
	// encoding/json reports a stray '}' or ']' as a
	// syntax error before ever returning it as a
	// token, so no honest input reaches it.
	if _, err := Parse([]byte(`}`)); err == nil {
		t.Fatalf("stray brace must error")
	}
}

// Parse error shapes (2026-12-12 extra hardening).
func TestParseErrorShapes(t *testing.T) {
	for _, body := range []string{"", "{", `{"a":}`, "[1,", `{"a":1`, "tru", "[}"} {
		if _, err := Parse([]byte(body)); err == nil {
			t.Fatalf("Parse(%q) succeeded", body)
		}
	}
	for _, body := range []string{"null", "true", "42", `"x"`, "[]", "{}"} {
		if _, err := Parse([]byte(body)); err != nil {
			t.Fatalf("Parse(%q) err = %v", body, err)
		}
	}
}
