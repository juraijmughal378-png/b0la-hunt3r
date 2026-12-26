package jwtclaims

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: disguised alg spellings, secret
// material embedded in claim names / identity labels,
// authz vocabulary gaps and homoglyph header names.

func reviewInventory(t *testing.T, label string, payload, header map[string]any) *models.JwtClaimInventory {
	t.Helper()
	inv := InventoryForIdentity(models.Identity{
		Label:       label,
		AuthHeaders: map[string]string{"Authorization": "Bearer " + token(payload, header)},
	})
	if inv == nil {
		t.Fatal("inventory is nil")
	}
	return inv
}

func TestReview20261226DisguisedAlgNone(t *testing.T) {
	for _, alg := range []string{"nоne", "ｎｏｎｅ", "none\u200b", "none\u0000"} {
		inv := reviewInventory(t, "alice",
			map[string]any{"sub": "6", "exp": 9999999999},
			map[string]any{"alg": alg, "typ": "JWT"})
		if inv.Algorithm != "none" {
			t.Fatalf("alg %q recorded as %q, want none", alg, inv.Algorithm)
		}
	}
	// Positive control: a genuine alg still records.
	inv := reviewInventory(t, "alice",
		map[string]any{"sub": "6", "exp": 9999999999},
		map[string]any{"alg": "HS256", "typ": "JWT"})
	if inv.Algorithm != "HS256" {
		t.Fatalf("algorithm = %q, want HS256", inv.Algorithm)
	}
}

func TestReview20261226EmbeddedCredentialInClaimNameAndLabel(t *testing.T) {
	// A credential prefix buried after a short stem is
	// still credential material: neither a claim name
	// nor an identity label may print it.
	secretStem := "x-" + "sk_live_" + strings.Repeat("Z", 10)
	inv := reviewInventory(t, secretStem,
		map[string]any{"sub": "6", secretStem: "v", "role": "user"},
		map[string]any{"alg": "HS256"})
	raw, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "sk_live_") ||
		strings.Contains(string(raw), secretStem) {
		t.Fatalf("embedded credential leaked: %s", raw)
	}
	if inv.IdentityLabel != "{redacted}" {
		t.Fatalf("label = %q, want {redacted}", inv.IdentityLabel)
	}
	// Positive control: the genuine role claim survives.
	found := false
	for _, c := range inv.Claims {
		if c.Path == "role" {
			found = true
		}
	}
	if !found {
		t.Fatalf("role claim missing: %+v", inv.Claims)
	}
}

func TestReview20261226AuthzVocabularyGaps(t *testing.T) {
	inv := reviewInventory(t, "alice", map[string]any{
		"sub": "6", "role_id": 3, "group": "admins",
		"capabilities": []any{"write"}, "is_owner": true,
		"user_type": "staff", "exp": 9999999999,
	}, map[string]any{"alg": "HS256"})
	for _, want := range []string{
		"role_id", "group", "capabilities", "is_owner", "user_type",
	} {
		if !containsStr(inv.AuthzClaims, want) {
			t.Fatalf("authz claims %v missing %q", inv.AuthzClaims, want)
		}
	}
}

func TestReview20261226HomoglyphHeaderAndCookieNames(t *testing.T) {
	tok := token(map[string]any{"sub": "6", "role": "user"},
		map[string]any{"alg": "HS256"})
	// Cyrillic А in the header name, Cyrillic о in the
	// cookie name: lenient stacks fold these, so the
	// token must still be found.
	inv := InventoryForIdentity(models.Identity{
		Label:       "alice",
		AuthHeaders: map[string]string{"Аuthorization": "Bearer " + tok},
	})
	if inv == nil || !containsStr(inv.AuthzClaims, "role") {
		t.Fatalf("homoglyph Authorization header missed: %+v", inv)
	}
	inv = InventoryForIdentity(models.Identity{
		Label:   "alice",
		Cookies: map[string]string{"tоken": tok},
	})
	if inv == nil || !containsStr(inv.AuthzClaims, "role") {
		t.Fatalf("homoglyph token cookie missed: %+v", inv)
	}
}
