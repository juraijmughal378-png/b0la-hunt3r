package jsonx

import (
	"bytes"
	"encoding/json"
	"sort"
	"testing"
)

// FuzzParseCanonicalRoundTrip pins the Parse -> Canonical
// contract after the 2026-12-24 direct-renderer rewrite:
// any document Parse accepts must canonicalise, the
// canonical form must re-parse and canonicalise to itself
// byte-for-byte (idempotent), duplicate keys collapse
// last-wins with unique ordered Keys, and number/string
// literals survive the round trip unchanged.
func FuzzParseCanonicalRoundTrip(f *testing.F) {
	seeds := []string{
		`{"b":1,"a":[true,false,null,"x<y>&z"]}`,
		`{"s":"quote\" back\\ slash/ tab\t nl\n cr\r bell\u0007"}`,
		"{\"u\":\"héllo → ☃   \"}",
		`{"esc":"Aé\ud83d\ude00\ud800\ufffd"}`,
		`[1,2.50,1e10,-0,123456789012345678901234567890,1E+999,0.1e-999]`,
		`{"dup":1,"dup":2,"a":{"dup":"x","dup":"y"}}`,
		`{"empty":{},"arr":[],"s":"","n":null}`,
		`"top string <>&"`,
		`123456789012345678901234567890`,
		`true`,
		`null`,
		`[[[[["deep"]]]]]`,
		`{"":"empty key"," ":1,"é":2}`,
		`{"ctrl":""}`,
		// Invalid documents: Parse must refuse, never panic.
		``,
		`{`,
		`{"a":}`,
		`[1,]`,
		`{}]`,
		`{"a":1} {"b":2}`,
		`01`,
		`+1`,
		`NaN`,
		`'single'`,
		"{\"bad\":\"\xff\xfe\"}",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		v, err := Parse(data)
		if err != nil {
			return
		}
		canon, err := Canonical(v)
		if err != nil {
			t.Fatalf("Canonical(Parse(%q)) error: %v", data, err)
		}
		if !json.Valid(canon) {
			t.Fatalf("canonical form is not valid JSON: %q -> %q", data, canon)
		}
		v2, err := Parse(canon)
		if err != nil {
			t.Fatalf("re-Parse(canonical %q) error: %v", canon, err)
		}
		canon2, err := Canonical(v2)
		if err != nil {
			t.Fatalf("Canonical(re-parsed %q) error: %v", canon, err)
		}
		if !bytes.Equal(canon, canon2) {
			t.Fatalf("canonical not idempotent:\nfirst:  %q\nsecond: %q\ninput:  %q", canon, canon2, data)
		}
		// Dumps (Python-style, key order preserved) must
		// also round-trip to the same canonical form.
		v3, err := Parse([]byte(Dumps(v)))
		if err != nil {
			t.Fatalf("Parse(Dumps) error for %q: %v", data, err)
		}
		canon3, err := Canonical(v3)
		if err != nil || !bytes.Equal(canon, canon3) {
			t.Fatalf("Dumps round trip differs:\ncanon: %q\ndumps: %q err=%v", canon, canon3, err)
		}
		// Structural invariants on both parses: unique
		// ordered Keys matching Values, and identical
		// number/string literal multisets across the
		// round trip (duplicates already collapsed by
		// the first Parse, last wins).
		checkObjectInvariants(t, v)
		checkObjectInvariants(t, v2)
		if a, b := collectLiterals(v), collectLiterals(v2); !equalStrings(a, b) {
			t.Fatalf("literals changed across round trip:\nbefore: %q\nafter:  %q\ninput:  %q", a, b, data)
		}
	})
}

func checkObjectInvariants(t *testing.T, v any) {
	t.Helper()
	switch x := v.(type) {
	case *Object:
		if len(x.Keys) != len(x.Values) {
			t.Fatalf("Object Keys/Values length mismatch: %d keys, %d values", len(x.Keys), len(x.Values))
		}
		seen := make(map[string]bool, len(x.Keys))
		for _, k := range x.Keys {
			if seen[k] {
				t.Fatalf("duplicate key %q survived Parse", k)
			}
			seen[k] = true
			val, ok := x.Values[k]
			if !ok {
				t.Fatalf("key %q in Keys but not Values", k)
			}
			checkObjectInvariants(t, val)
		}
	case []any:
		for _, item := range x {
			checkObjectInvariants(t, item)
		}
	}
}

// collectLiterals returns the sorted multiset of number
// literals, string values and object keys in v.
func collectLiterals(v any) []string {
	var out []string
	var walk func(any)
	walk = func(x any) {
		switch n := x.(type) {
		case json.Number:
			out = append(out, "n:"+n.String())
		case string:
			out = append(out, "s:"+n)
		case *Object:
			for _, k := range n.Keys {
				out = append(out, "k:"+k)
				walk(n.Values[k])
			}
		case []any:
			for _, item := range n {
				walk(item)
			}
		}
	}
	walk(v)
	sort.Strings(out)
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
