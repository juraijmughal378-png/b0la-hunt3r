package jwtclaims

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Mirrors tests/test_jwtclaims.py case for case. Tokens here are
// hand-built with base64url segments — no signing, no network.

func b64(data map[string]any) string {
	raw, err := json.Marshal(data)
	if err != nil {
		panic(err)
	}
	return strings.TrimRight(base64.URLEncoding.EncodeToString(raw), "=")
}

func token(payload map[string]any, header map[string]any) string {
	if header == nil {
		header = map[string]any{"alg": "RS256", "typ": "JWT"}
	}
	return b64(header) + "." + b64(payload) + ".sig"
}

func TestDecodeJWTRoundTrip(t *testing.T) {
	header, payload, ok := DecodeJWT(token(
		map[string]any{"sub": "6", "role": "ROLE_USER", "exp": 9999999999}, nil))
	if !ok {
		t.Fatal("decode failed")
	}
	if header["alg"] != "RS256" {
		t.Fatalf("alg = %v, want RS256", header["alg"])
	}
	if payload["role"] != "ROLE_USER" {
		t.Fatalf("role = %v, want ROLE_USER", payload["role"])
	}
}

func TestDecodeJWTRejectsMalformed(t *testing.T) {
	for _, bad := range []string{"not-a-jwt", "aaa.bbb", "!!!.@@@.###", ""} {
		if _, _, ok := DecodeJWT(bad); ok {
			t.Fatalf("DecodeJWT(%q) succeeded, want failure", bad)
		}
	}
}

func TestInventoryRecordsNamesAndTypesNotValues(t *testing.T) {
	identity := models.Identity{
		Label: "alice",
		AuthHeaders: map[string]string{
			"Authorization": "Bearer " + token(
				map[string]any{"sub": "6", "role": "ROLE_USER", "exp": 9999999999}, nil),
		},
	}
	inventory := InventoryForIdentity(identity)
	if inventory == nil {
		t.Fatal("inventory is nil")
	}
	if inventory.IdentityLabel != "alice" {
		t.Fatalf("label = %q, want alice", inventory.IdentityLabel)
	}
	if inventory.Algorithm != "RS256" {
		t.Fatalf("algorithm = %q, want RS256", inventory.Algorithm)
	}
	if !inventory.HasExpiry {
		t.Fatal("has_expiry = false, want true")
	}
	claims := map[string]string{}
	for _, entry := range inventory.Claims {
		claims[entry.Path] = entry.Value.(string)
	}
	if claims["role"] != "string" {
		t.Fatalf("role type = %q, want string", claims["role"])
	}
	if claims["exp"] != "number" {
		t.Fatalf("exp type = %q, want number", claims["exp"])
	}
	// Values never leak into the inventory.
	if strings.Contains(fmt.Sprintf("%+v", inventory), "ROLE_USER") {
		t.Fatal("inventory contains the role value ROLE_USER")
	}
	for name := range claims {
		if name == "6" {
			t.Fatal("claim name 6 present — a value leaked into a name")
		}
	}
	if !reflect.DeepEqual(inventory.AuthzClaims, []string{"role"}) {
		t.Fatalf("authz_claims = %v, want [role]", inventory.AuthzClaims)
	}
	if !reflect.DeepEqual(inventory.IDClaims, []string{"sub"}) {
		t.Fatalf("id_claims = %v, want [sub]", inventory.IDClaims)
	}
}

func TestInventoryFromTokenCookie(t *testing.T) {
	identity := models.Identity{
		Label:   "bob",
		Cookies: map[string]string{"token": token(map[string]any{"sub": "7", "exp": 1}, nil)},
	}
	inventory := InventoryForIdentity(identity)
	if inventory == nil {
		t.Fatal("inventory is nil")
	}
	if !reflect.DeepEqual(inventory.IDClaims, []string{"sub"}) {
		t.Fatalf("id_claims = %v, want [sub]", inventory.IDClaims)
	}
}

func TestInventoryExpandsNestedObjectClaims(t *testing.T) {
	identity := models.Identity{
		Label: "juice-alice",
		AuthHeaders: map[string]string{
			"Authorization": "Bearer " + token(
				map[string]any{"data": map[string]any{"id": 26, "role": "customer"}, "iat": 1}, nil),
		},
	}
	inventory := InventoryForIdentity(identity)
	if inventory == nil {
		t.Fatal("inventory is nil")
	}
	claims := map[string]string{}
	for _, entry := range inventory.Claims {
		claims[entry.Path] = entry.Value.(string)
	}
	for _, want := range [][2]string{
		{"data", "object"}, {"data.role", "string"}, {"data.id", "number"},
	} {
		if claims[want[0]] != want[1] {
			t.Fatalf("claim %q = %q, want %q", want[0], claims[want[0]], want[1])
		}
	}
	// The nested role is still recognised as authorisation-weight,
	// and the nested id as an identifying claim — by leaf name.
	if !reflect.DeepEqual(inventory.AuthzClaims, []string{"data.role"}) {
		t.Fatalf("authz_claims = %v, want [data.role]", inventory.AuthzClaims)
	}
	if !reflect.DeepEqual(inventory.IDClaims, []string{"data.id"}) {
		t.Fatalf("id_claims = %v, want [data.id]", inventory.IDClaims)
	}
	// Values never leak into the inventory.
	if strings.Contains(fmt.Sprintf("%+v", inventory), "customer") {
		t.Fatal("inventory contains the role value customer")
	}
}

func TestInventoryNoneWithoutToken(t *testing.T) {
	if inv := InventoryForIdentity(models.Identity{Label: "nobody"}); inv != nil {
		t.Fatalf("inventory = %+v, want nil", inv)
	}
	bad := models.Identity{
		Label:       "bad",
		AuthHeaders: map[string]string{"Authorization": "Bearer junk"},
	}
	if inv := InventoryForIdentity(bad); inv != nil {
		t.Fatalf("inventory = %+v, want nil", inv)
	}
}

func TestCompareFlagsDifferingClaims(t *testing.T) {
	alice := InventoryForIdentity(models.Identity{
		Label: "alice",
		AuthHeaders: map[string]string{"Authorization": "Bearer " + token(
			map[string]any{"sub": "6", "role": "ROLE_USER", "exp": 1}, nil)},
	})
	bob := InventoryForIdentity(models.Identity{
		Label: "bob",
		AuthHeaders: map[string]string{"Authorization": "Bearer " + token(
			map[string]any{"sub": "7", "role": "ROLE_ADMIN", "scope": "all", "exp": 1}, nil)},
	})
	if alice == nil || bob == nil {
		t.Fatal("inventories are nil")
	}
	compared := CompareInventories([]models.JwtClaimInventory{*alice, *bob})
	// scope is present for bob only; sub/role are present in both
	// with the same type, so they do not differ by name or type.
	if !reflect.DeepEqual(compared.DifferingClaims, []string{"scope"}) {
		t.Fatalf("differing_claims = %v, want [scope]", compared.DifferingClaims)
	}
	if !reflect.DeepEqual(compared.SharedAuthzClaims, []string{"role"}) {
		t.Fatalf("shared_authz_claims = %v, want [role]", compared.SharedAuthzClaims)
	}
	if len(compared.NoExpiry) != 0 {
		t.Fatalf("no_expiry = %v, want []", compared.NoExpiry)
	}
}

func TestCompareFlagsMissingExpiry(t *testing.T) {
	noExp := InventoryForIdentity(models.Identity{
		Label: "alice",
		AuthHeaders: map[string]string{"Authorization": "Bearer " + token(
			map[string]any{"sub": "6"}, nil)},
	})
	if noExp == nil {
		t.Fatal("inventory is nil")
	}
	compared := CompareInventories([]models.JwtClaimInventory{*noExp})
	if !reflect.DeepEqual(compared.NoExpiry, []string{"alice"}) {
		t.Fatalf("no_expiry = %v, want [alice]", compared.NoExpiry)
	}
	if len(compared.DifferingClaims) != 0 {
		t.Fatalf("differing_claims = %v, want []", compared.DifferingClaims)
	}
}
