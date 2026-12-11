package jwtclaims

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 11 fuzz target (2026-12-10): jwtclaims had no fuzz
// target. Invariants: arbitrary token text never panics
// DecodeJWT / InventoryForIdentity / CompareInventories;
// an inventory records claim names and JSON types only, so
// a planted claim value never appears in it (the algorithm
// name is recorded by design, so the canary is planted in
// claim values, never in alg); claim entries and the
// comparison lists stay sorted.
func FuzzInventoryNeverLeaksClaimValues(f *testing.F) {
	f.Add("aaa.bbb.ccc", "ROLE_USER")
	f.Add("", "")
	f.Add("not-a-jwt", "x")
	f.Add("e30.e30.sig", "nested")
	const canary = "canary-claim-value-9f27"
	f.Fuzz(func(t *testing.T, rawToken, value string) {
		// Arbitrary token text: decode + inventory must not
		// panic whatever the segments contain.
		_, _, _ = DecodeJWT(rawToken)
		_ = InventoryForIdentity(models.Identity{
			Label:       "fuzz",
			AuthHeaders: map[string]string{"Authorization": "Bearer " + rawToken},
		})
		_ = InventoryForIdentity(models.Identity{
			Label:   "fuzz",
			Cookies: map[string]string{"token": rawToken},
		})

		// Planted values under fixed claim names, with the
		// fuzzed string riding along as a claim value.
		payload := map[string]any{
			"sub":   canary,
			"role":  value + canary,
			"email": canary + "@example.test",
			"exp":   9999999999,
			"data": map[string]any{
				"tenant_id": canary,
				"is_admin":  true,
				"deep":      map[string]any{"scope": canary},
			},
			"groups": []any{canary},
		}
		inv := InventoryForIdentity(models.Identity{
			Label: "alice",
			AuthHeaders: map[string]string{
				"Authorization": "Bearer " + token(payload, nil)},
		})
		if inv == nil {
			t.Fatal("inventory nil for a well-formed token")
		}
		raw, err := json.Marshal(inv)
		if err != nil {
			t.Fatalf("marshal inventory: %v", err)
		}
		if strings.Contains(string(raw), canary) {
			t.Fatalf("claim value leaked into inventory: %s", raw)
		}
		if !sort.SliceIsSorted(inv.Claims, func(i, j int) bool {
			if inv.Claims[i].Path != inv.Claims[j].Path {
				return inv.Claims[i].Path < inv.Claims[j].Path
			}
			return inv.Claims[i].Value.(string) < inv.Claims[j].Value.(string)
		}) {
			t.Fatalf("claims not sorted: %+v", inv.Claims)
		}
		for _, entry := range inv.Claims {
			switch entry.Value.(string) {
			case "null", "bool", "number", "string", "array", "object":
			default:
				t.Fatalf("claim %q has non-JSON type %q", entry.Path, entry.Value)
			}
		}
		if !slices.IsSorted(inv.AuthzClaims) || !slices.IsSorted(inv.IDClaims) {
			t.Fatalf("authz/id claims not sorted: %v %v", inv.AuthzClaims, inv.IDClaims)
		}

		// Comparison against a second identity whose token
		// carries the same canary values: still no leak, and
		// every list sorted.
		other := InventoryForIdentity(models.Identity{
			Label:   "bob",
			Cookies: map[string]string{"token": token(payload, nil)},
		})
		cmp := CompareInventories([]models.JwtClaimInventory{*inv, *other})
		raw, err = json.Marshal(cmp)
		if err != nil {
			t.Fatalf("marshal comparison: %v", err)
		}
		if strings.Contains(string(raw), canary) {
			t.Fatalf("claim value leaked into comparison: %s", raw)
		}
		for _, list := range [][]string{cmp.DifferingClaims, cmp.SharedAuthzClaims, cmp.NoExpiry} {
			if !slices.IsSorted(list) {
				t.Fatalf("comparison list not sorted: %v", list)
			}
		}
	})
}
