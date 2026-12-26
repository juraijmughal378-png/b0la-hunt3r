package jwtclaims

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage tests for the branches the main suite does
// not reach: pythonStr shapes, malformed JWTs, jsonType
// classes, and inventory comparison edges.

func TestPythonStrShapes(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{"abc", "abc"},
		{true, "True"},
		{false, "False"},
		{nil, "None"},
		{42, "42"},
		{1.5, "1.5"},
		{[]string{"a", "b"}, `["a","b"]`},
		{map[string]any{"k": 1}, `{"k":1}`},
	}
	for _, tc := range cases {
		if got := pythonStr(tc.in); got != tc.want {
			t.Errorf("pythonStr(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
	// An unmarshalable value renders empty.
	if got := pythonStr(make(chan int)); got != "" {
		t.Errorf("pythonStr(chan) = %q, want empty", got)
	}
}

func TestDecodeJWTMalformed(t *testing.T) {
	// Two parts only.
	if _, _, ok := DecodeJWT("abc.def"); ok {
		t.Fatalf("two-part token decoded")
	}
	// Bad base64 in the payload.
	if _, _, ok := DecodeJWT("eyJhbGciOiJIUzI1NiJ9.!!!.sig"); ok {
		t.Fatalf("bad base64 decoded")
	}
	// Payload is not a JSON object.
	if _, _, ok := DecodeJWT("eyJhbGciOiJIUzI1NiJ9.aGVsbG8.sig"); ok {
		t.Fatalf("non-object payload decoded")
	}
	// Header is not a JSON object either.
	if _, _, ok := DecodeJWT("aGVsbG8.eyJzdWIiOiIxIn0.sig"); ok {
		t.Fatalf("non-object header decoded")
	}
	// Empty token.
	if _, _, ok := DecodeJWT(""); ok {
		t.Fatalf("empty token decoded")
	}
}

func TestJSONTypeClasses(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{"x", "string"},
		{true, "bool"},
		{float64(1), "number"},
		{[]any{}, "array"},
		{map[string]any{}, "object"},
		{nil, "null"},
	}
	for _, tc := range cases {
		if got := jsonType(tc.in); got != tc.want {
			t.Errorf("jsonType(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCompareInventoriesEdges(t *testing.T) {
	// Empty input: empty comparison, no crash.
	if got := CompareInventories(nil); len(got.DifferingClaims) != 0 || len(got.SharedAuthzClaims) != 0 || len(got.NoExpiry) != 0 {
		t.Fatalf("empty comparison: %+v", got)
	}
	a := models.JwtClaimInventory{IdentityLabel: "alice", HasExpiry: true, Claims: []models.CoreProjectionPair{
		{Path: "sub", Value: "alice"},
		{Path: "role", Value: "admin"},
	}}
	b := models.JwtClaimInventory{IdentityLabel: "bob", HasExpiry: false, Claims: []models.CoreProjectionPair{
		{Path: "sub", Value: "bob"},
		{Path: "role", Value: "user"},
	}}
	got := CompareInventories([]models.JwtClaimInventory{a, b})
	if len(got.NoExpiry) != 1 || got.NoExpiry[0] != "bob" {
		t.Fatalf("no-expiry: %v", got.NoExpiry)
	}
	// role differs between identities, so it is a
	// differing claim; sub differs too.
	for _, want := range []string{"role", "sub"} {
		found := false
		for _, name := range got.DifferingClaims {
			if name == want {
				found = true
			}
		}
		if !found {
			t.Errorf("differing claims %v missing %q", got.DifferingClaims, want)
		}
	}
	// Identical inventories: nothing differs.
	if got := CompareInventories([]models.JwtClaimInventory{a, a}); len(got.DifferingClaims) != 0 {
		t.Fatalf("identical inventories differ: %v", got.DifferingClaims)
	}
}

func TestInventoryForIdentityNoToken(t *testing.T) {
	id := models.Identity{Label: "alice"}
	if got := InventoryForIdentity(id); got != nil {
		t.Fatalf("tokenless identity inventoried: %+v", got)
	}
}

func TestDecodeJWTValidShape(t *testing.T) {
	// Header {"alg":"none"} and payload {"sub":"alice"}
	// hand-encoded: eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbGljZSJ9.
	token := "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbGljZSJ9."
	header, payload, ok := DecodeJWT(token)
	if !ok {
		t.Fatalf("valid token rejected")
	}
	if header["alg"] != "none" || payload["sub"] != "alice" {
		t.Fatalf("header=%v payload=%v", header, payload)
	}
	// b64URLDecode of a bad segment fails.
	if _, ok := b64URLDecode("!!!"); ok {
		t.Fatalf("bad segment decoded")
	}
	// A segment decoding to JSON null is not an object.
	if _, _, ok := DecodeJWT("eyJhbGciOiJub25lIn0.bnVsbA."); ok {
		t.Fatalf("null payload must not decode")
	}
	// jsonType's default: a plain Go value is unknown.
	if got := jsonType(42); got != "unknown" {
		t.Fatalf("jsonType(42) = %q", got)
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branch was CompareInventories' shared-claim
// deletion: a claim present in the first inventory's
// authz set but absent from the second's must drop out
// of the shared set. The sort's value tiebreak in
// InventoryForIdentity stays uncovered by design:
// claimEntries emits one entry per map key, so two
// entries never share a path.
func TestCompareInventoriesSharedDeletion(t *testing.T) {
	a := models.JwtClaimInventory{IdentityLabel: "alice", HasExpiry: true,
		AuthzClaims: []string{"role", "scope"},
		Claims:      []models.CoreProjectionPair{{Path: "role", Value: "admin"}}}
	b := models.JwtClaimInventory{IdentityLabel: "bob", HasExpiry: true,
		AuthzClaims: []string{"role"},
		Claims:      []models.CoreProjectionPair{{Path: "role", Value: "user"}}}
	got := CompareInventories([]models.JwtClaimInventory{a, b})
	if len(got.SharedAuthzClaims) != 1 || got.SharedAuthzClaims[0] != "role" {
		t.Fatalf("shared = %v, want [role]", got.SharedAuthzClaims)
	}
	// Both inventories carrying the same authz set
	// keeps both claims shared.
	c := models.JwtClaimInventory{IdentityLabel: "carol", HasExpiry: true,
		AuthzClaims: []string{"role", "scope"}}
	got = CompareInventories([]models.JwtClaimInventory{a, c})
	if len(got.SharedAuthzClaims) != 2 {
		t.Fatalf("shared = %v, want [role scope]", got.SharedAuthzClaims)
	}
}
