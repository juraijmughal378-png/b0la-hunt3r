package jsonx

import (
	"encoding/json"
	"strings"
	"testing"
)

// Hardening tests, 2026-12-15. The package contract is Python
// parity: Parse mirrors json.loads (insertion-ordered keys,
// numbers kept literal) and Canonical mirrors
// json.dumps(sort_keys=True, separators=(",", ":")). These
// tests pin that contract at the edges: canonical output must
// be deterministic regardless of input key order, duplicate
// keys must behave like a Python dict, deep nesting must not
// crash the process, large numbers must keep full precision,
// and invalid documents — including trailing data after a
// valid value, which json.loads rejects — must error.

// Canonical output depends only on the document's content, not
// on the order its keys arrived in, and is byte-identical on
// every render (Go map iteration must never leak through).
func TestCanonicalDeterministicAcrossInputOrder(t *testing.T) {
	permutations := []string{
		`{"z":1,"a":{"d":4,"b":2},"m":[{"y":1,"x":2},{"w":3,"v":4}],"n":null}`,
		`{"n":null,"m":[{"x":2,"y":1},{"v":4,"w":3}],"a":{"b":2,"d":4},"z":1}`,
		`{"m":[{"y":1,"x":2},{"v":4,"w":3}],"z":1,"n":null,"a":{"d":4,"b":2}}`,
	}
	want := `{"a":{"b":2,"d":4},"m":[{"x":2,"y":1},{"v":4,"w":3}],"n":null,"z":1}`
	for _, doc := range permutations {
		v, err := Parse([]byte(doc))
		if err != nil {
			t.Fatalf("Parse(%s): %v", doc, err)
		}
		for i := 0; i < 100; i++ {
			out, err := Canonical(v)
			if err != nil {
				t.Fatalf("Canonical(%s): %v", doc, err)
			}
			if string(out) != want {
				t.Fatalf("Canonical(%s) iteration %d = %s, want %s", doc, i, out, want)
			}
		}
	}
}

// Key sorting is plain lexicographic order: digit keys sort as
// strings ("10" before "2"), uppercase before "_" before
// lowercase, and non-ASCII after ASCII — matching Python's
// sort_keys for these keys.
func TestCanonicalSortOrderEdgeKeys(t *testing.T) {
	v, err := Parse([]byte(`{"a":1,"_":2,"Z":3,"A":4,"2":5,"10":6,"é":7,"z":8,"":9}`))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"":9,"10":6,"2":5,"A":4,"Z":3,"_":2,"a":1,"z":8,"é":7}`
	if string(out) != want {
		t.Fatalf("Canonical = %s, want %s", out, want)
	}
}

// Duplicate keys behave like a Python dict: the key keeps its
// first-seen position, the last value wins, and it renders
// exactly once in both Dumps and Canonical.
func TestParseDuplicateKeysPythonSemantics(t *testing.T) {
	v, err := Parse([]byte(`{"b": 1, "a": 1, "b": 2}`))
	if err != nil {
		t.Fatal(err)
	}
	obj, ok := v.(*Object)
	if !ok {
		t.Fatalf("parsed %T, want *Object", v)
	}
	if len(obj.Keys) != 2 || obj.Keys[0] != "b" || obj.Keys[1] != "a" {
		t.Fatalf("keys = %v, want [b a] (first-seen position, no repeats)", obj.Keys)
	}
	if n, ok := obj.Values["b"].(json.Number); !ok || n.String() != "2" {
		t.Fatalf("Values[b] = %v, want last value 2", obj.Values["b"])
	}
	if got := Dumps(v); got != `{"b": 2, "a": 1}` {
		t.Fatalf("Dumps = %s, want {\"b\": 2, \"a\": 1}", got)
	}
	out, err := Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `{"a":1,"b":2}` {
		t.Fatalf("Canonical = %s, want {\"a\":1,\"b\":2}", out)
	}

	// Same rule nested, and when every key is a duplicate.
	v, err = Parse([]byte(`{"x": {"k": 1, "k": 2, "k": 3}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := Dumps(v); got != `{"x": {"k": 3}}` {
		t.Fatalf("nested Dumps = %s, want {\"x\": {\"k\": 3}}", got)
	}
}

// Moderately deep documents parse and render; absurdly deep
// documents fail with an error instead of crashing or hanging
// (encoding/json caps nesting at 10000; parseValue's recursion
// must surface that as an error, never a panic).
func TestParseDeepNesting(t *testing.T) {
	const depth = 1000
	doc := strings.Repeat("[", depth) + "1" + strings.Repeat("]", depth)
	v, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse depth %d: %v", depth, err)
	}
	out, err := Canonical(v)
	if err != nil {
		t.Fatalf("Canonical depth %d: %v", depth, err)
	}
	if string(out) != doc {
		t.Fatalf("Canonical depth %d changed the document (len %d, want %d)", depth, len(out), len(doc))
	}
	if got := Dumps(v); got != doc {
		t.Fatalf("Dumps depth %d changed the document (len %d, want %d)", depth, len(got), len(doc))
	}

	// Deep object nesting likewise.
	objDoc := strings.Repeat(`{"a":`, 500) + "1" + strings.Repeat("}", 500)
	v, err = Parse([]byte(objDoc))
	if err != nil {
		t.Fatalf("Parse object depth 500: %v", err)
	}
	out, err = Canonical(v)
	if err != nil {
		t.Fatalf("Canonical object depth 500: %v", err)
	}
	if string(out) != objDoc {
		t.Fatalf("Canonical object depth 500 changed the document")
	}

	// Beyond the decoder's nesting cap: an error, not a crash.
	tooDeep := strings.Repeat("[", 20000) + "1" + strings.Repeat("]", 20000)
	if _, err := Parse([]byte(tooDeep)); err == nil {
		t.Fatal("Parse of 20000-deep nesting succeeded, want error")
	}
	tooDeepObj := strings.Repeat(`{"a":`, 20000) + "1" + strings.Repeat("}", 20000)
	if _, err := Parse([]byte(tooDeepObj)); err == nil {
		t.Fatal("Parse of 20000-deep object nesting succeeded, want error")
	}
}

// Numbers keep their exact literal form end to end: integers
// past float64 precision, huge/tiny exponents, and long
// decimals are never rounded, reformatted, or collapsed.
func TestLargeNumbersKeepPrecision(t *testing.T) {
	literals := []string{
		"9007199254740993",                 // 2^53 + 1: not representable in float64
		"9007199254740992",                 // its float64 neighbour — must stay distinct
		"123456789012345678901234567890",   // far beyond int64/uint64
		"-123456789012345678901234567890",  // negative, same magnitude
		"1e400",                            // beyond float64 range
		"-1e-400",                          // below float64 range
		"0.123456789012345678901234567890", // long decimal tail
		"1.000000000000000000000000001",    // trailing precision
		"-0",                               // signed zero keeps its sign
		"0e0",                              // exponent form kept literal
	}
	for _, lit := range literals {
		v, err := Parse([]byte(lit))
		if err != nil {
			t.Fatalf("Parse(%s): %v", lit, err)
		}
		num, ok := v.(json.Number)
		if !ok {
			t.Fatalf("Parse(%s) = %T, want json.Number", lit, v)
		}
		if num.String() != lit {
			t.Fatalf("Parse(%s) kept %q", lit, num.String())
		}
		out, err := Canonical(v)
		if err != nil {
			t.Fatalf("Canonical(%s): %v", lit, err)
		}
		if string(out) != lit {
			t.Fatalf("Canonical(%s) = %s", lit, out)
		}
		if got := Dumps(v); got != lit {
			t.Fatalf("Dumps(%s) = %s", lit, got)
		}
	}

	// Inside a document, neighbouring large integers must not
	// collapse into one canonical form.
	doc := `{"b":9007199254740993,"a":9007199254740992}`
	v, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":9007199254740992,"b":9007199254740993}`
	if string(out) != want {
		t.Fatalf("Canonical = %s, want %s", out, want)
	}
}

// Invalid documents error — including trailing data after a
// complete value (json.loads raises "Extra data") — while
// surrounding whitespace stays legal.
func TestParseInvalidJSON(t *testing.T) {
	invalid := []string{
		`{"a":1} {"b":2}`,  // trailing second document
		`{"a":1} garbage`,  // trailing junk
		`[1,2] [3]`,        // trailing array
		`1 2`,              // trailing scalar
		`"x" "y"`,          // trailing string
		`true false`,       // trailing literal
		`{"a":1,}`,         // trailing comma in object
		`[1,2,]`,           // trailing comma in array
		`{'a':1}`,          // single quotes
		`{a:1}`,            // unquoted key
		`NaN`,              // not JSON
		`Infinity`,         // not JSON
		`-Infinity`,        // not JSON
		`+1`,               // leading plus
		`01`,               // leading zero
		`.5`,               // missing integer part
		`1.`,               // missing fraction digits
		`1e`,               // missing exponent digits
		`--1`,              // double sign
		`"bad \x escape"`,  // invalid escape
		`"\u12"`,           // truncated unicode escape
		"\"raw\tcontrol\"", // unescaped control character in string
		`{"a" 1}`,          // missing colon
		`{"a":1 "b":2}`,    // missing comma
		`[1 2]`,            // missing comma in array
		`nul`,              // truncated literal
		`True`,             // Python literal, not JSON
		`None`,             // Python literal, not JSON
		"\xef\xbb\xbf{}",   // UTF-8 BOM is not JSON whitespace
	}
	for _, doc := range invalid {
		if v, err := Parse([]byte(doc)); err == nil {
			t.Errorf("Parse(%q) = %v, want error", doc, v)
		}
	}

	for _, doc := range []string{"  {\"a\":1}  ", "\n\t[1, 2]\r\n", " 42 "} {
		if _, err := Parse([]byte(doc)); err != nil {
			t.Errorf("Parse(%q) with surrounding whitespace: %v", doc, err)
		}
	}
}
