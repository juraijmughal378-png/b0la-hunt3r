package ownership

import (
	"encoding/json"
	"reflect"
	"testing"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were Families() itself (an exported
// method with zero coverage), contentDigest's Canonical
// error, scalarEqual's nil and mixed-number branches,
// numbersEqual's float and string-fallback paths,
// idString's non-integer/bool forms, and EndpointFamily's
// token-segment and long-segment cases.
func TestFamiliesGroupsAndSorts(t *testing.T) {
	omap := NewOwnershipMap()
	omap.Observe(getExchange("alice", "http://127.0.0.1:8888/api/orders/42"))
	omap.Observe(getExchange("alice", "http://127.0.0.1:8888/api/orders/7"))
	omap.Observe(getExchange("bob", "http://127.0.0.1:8888/api/products/9"))
	families := omap.Families()
	if len(families) != 2 {
		t.Fatalf("families = %+v, want 2", families)
	}
	if got := families["api/orders/{id}"]; !reflect.DeepEqual(got, []string{"42", "7"}) {
		t.Fatalf("orders family = %v, want [42 7] sorted", got)
	}
	if got := families["api/products/{id}"]; !reflect.DeepEqual(got, []string{"9"}) {
		t.Fatalf("products family = %v", got)
	}
	if got := len(omap.AllObjects()); got != 3 {
		t.Fatalf("all objects = %d, want 3", got)
	}
}

func TestContentDigestError(t *testing.T) {
	// An unmarshalable value (a func) cannot be
	// canonicalised: the digest is empty, not a panic.
	if got := contentDigest(func() {}); got != "" {
		t.Fatalf("func digest = %q, want empty", got)
	}
	if got := contentDigest(map[string]any{"a": 1}); got == "" {
		t.Fatalf("plain object must have a digest")
	}
}

func TestScalarEqualBranches(t *testing.T) {
	if !scalarEqual(nil, nil) {
		t.Fatalf("nil must equal nil")
	}
	if scalarEqual(nil, "x") || scalarEqual("x", nil) {
		t.Fatalf("nil must not equal a value")
	}
	if scalarEqual(json.Number("7"), "7") {
		t.Fatalf("a number must not equal a string")
	}
	if !scalarEqual(json.Number("7"), json.Number("7.0")) {
		t.Fatalf("7 must equal 7.0 numerically")
	}
	if !scalarEqual("abc", "abc") || scalarEqual("abc", "abd") {
		t.Fatalf("string equality wrong")
	}
}

func TestNumbersEqualPaths(t *testing.T) {
	if !numbersEqual(json.Number("7.0"), json.Number("7")) {
		t.Fatalf("7.0 must equal 7")
	}
	// 1e400 overflows float64: the string fallback
	// decides.
	if !numbersEqual(json.Number("1e400"), json.Number("1e400")) {
		t.Fatalf("identical overflow numbers must be equal by string")
	}
	if numbersEqual(json.Number("1e400"), json.Number("2e400")) {
		t.Fatalf("different overflow numbers must not be equal")
	}
}

func TestIDStringBranches(t *testing.T) {
	if _, ok := idString(json.Number("1.5")); ok {
		t.Fatalf("float must not be an ID")
	}
	if _, ok := idString(true); ok {
		t.Fatalf("bool must not be an ID")
	}
	if s, ok := idString("abc-123"); !ok || s != "abc-123" {
		t.Fatalf("string ID = %q, %v", s, ok)
	}
}

func TestEndpointFamilyTokenAndLongSegments(t *testing.T) {
	// A 32-hex token segment folds to {redacted}.
	if got := EndpointFamily("GET https://api.example.test/v1/a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", ""); got != "v1/{redacted}" {
		t.Fatalf("token family = %q", got)
	}
	// A 20+ char plain segment folds to {id}.
	if got := EndpointFamily("GET https://api.example.test/v1/abcdefghijklmnopqrst", ""); got != "v1/{id}" {
		t.Fatalf("long family = %q", got)
	}
	// The object ID itself folds even when not
	// ID-shaped.
	if got := EndpointFamily("GET https://api.example.test/v1/orders/ORD-9", "ORD-9"); got != "v1/orders/{id}" {
		t.Fatalf("object-ID family = %q", got)
	}
}
