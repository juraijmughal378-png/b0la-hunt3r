package jwtclaims

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func b64raw(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

// Wave 43: a segment that is not exactly one JSON object
// (trailing garbage or a second object) is not a JWT
// segment; trailing whitespace stays fine.
func TestWave43SegmentTrailingGarbage(t *testing.T) {
	good := token(map[string]any{"sub": "6", "role": "user"}, nil)
	parts := strings.Split(good, ".")
	for _, bad := range []string{
		b64raw(`{"alg":"RS256"}x`) + "." + parts[1] + ".sig",
		b64raw(`{"alg":"RS256"}{"alg":"none"}`) + "." + parts[1] + ".sig",
		parts[0] + "." + b64raw(`{"sub":"6"}}`) + ".sig",
		parts[0] + "." + b64raw(`{"sub":"6"} {"role":"admin"}`) + ".sig",
	} {
		if _, _, ok := DecodeJWT(bad); ok {
			t.Fatalf("DecodeJWT accepted trailing garbage: %q", bad)
		}
	}
	okTok := b64raw("{\"alg\":\"RS256\"} \t") + "." +
		b64raw("{\"sub\":\"6\"}\n") + ".sig"
	if _, _, ok := DecodeJWT(okTok); !ok {
		t.Fatal("trailing whitespace segment rejected")
	}
}

// Case-variant duplicate header/cookie names must resolve
// deterministically (map iteration must not pick the
// token), capitalised spelling first.
func TestWave43DeterministicTokenSource(t *testing.T) {
	good := token(map[string]any{"sub": "6", "role": "user"}, nil)
	other := token(map[string]any{"sub": "7", "role": "admin"}, nil)
	id := models.Identity{
		Label: "alice",
		AuthHeaders: map[string]string{
			"Authorization": "Bearer " + good,
			"authorization": "Bearer " + other,
		},
	}
	for i := 0; i < 50; i++ {
		if got := TokenForIdentity(id); got != good {
			t.Fatalf("run %d: header token = %q, want capitalised-first", i, got)
		}
	}
	id = models.Identity{
		Label:   "alice",
		Cookies: map[string]string{"Token": good, "token": other},
	}
	for i := 0; i < 50; i++ {
		if got := TokenForIdentity(id); got != good {
			t.Fatalf("run %d: cookie token = %q, want capitalised-first", i, got)
		}
	}
}

// ID-shaped claim names (ObjectId / UUID-without-dashes
// hex) are identifiers, not claim vocabulary: they fold
// to {claim} instead of leaking. Ordinary names stay.
func TestWave43IDShapedClaimNamesFold(t *testing.T) {
	id := models.Identity{
		Label: "alice",
		AuthHeaders: map[string]string{
			"Authorization": "Bearer " + token(map[string]any{
				"0123456789abcdef01234567":         "x",
				"550e8400e29b41d4a716446655440000": "y",
				"tenant2":                          "z",
				"sub":                              "6",
			}, nil),
		},
	}
	inv := InventoryForIdentity(id)
	if inv == nil {
		t.Fatal("inventory nil")
	}
	rendered := ""
	for _, c := range inv.Claims {
		rendered += c.Path + " "
	}
	for _, leak := range []string{
		"0123456789abcdef01234567",
		"550e8400e29b41d4a716446655440000",
	} {
		if strings.Contains(rendered, leak) {
			t.Fatalf("ID-shaped claim name leaked: %s", rendered)
		}
	}
	if !strings.Contains(rendered, "tenant2") {
		t.Fatalf("ordinary claim name folded: %s", rendered)
	}
}

// Authorisation weight hiding in array-in-array objects
// and in user_role/userRole spellings is inventoried.
func TestWave43NestedArrayAndRoleSpellings(t *testing.T) {
	id := models.Identity{
		Label: "alice",
		AuthHeaders: map[string]string{
			"Authorization": "Bearer " + token(map[string]any{
				"data":      []any{[]any{map[string]any{"role": "admin"}}},
				"user_role": "admin",
				"userRole":  "admin",
			}, nil),
		},
	}
	inv := InventoryForIdentity(id)
	if inv == nil {
		t.Fatal("inventory nil")
	}
	joined := strings.Join(inv.AuthzClaims, ",")
	for _, want := range []string{"data.role", "user_role", "userRole"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("authz claims %q missing %q", joined, want)
		}
	}
}

// Identity labels are normalised (no Detail/list
// injection, padding aggregates), an empty label is not
// listed as a no-expiry identity, and an oversized
// segment is refused rather than decoded unbounded.
func TestWave43LabelAndSegmentBounds(t *testing.T) {
	noExp := token(map[string]any{"sub": "6"}, nil)
	id := models.Identity{
		Label:       " alice\nFAKE ",
		AuthHeaders: map[string]string{"Authorization": "Bearer " + noExp},
	}
	inv := InventoryForIdentity(id)
	if inv == nil || inv.IdentityLabel != "alice" {
		t.Fatalf("inventory = %+v", inv)
	}
	cmp := CompareInventories([]models.JwtClaimInventory{
		*inv, {IdentityLabel: "  ", HasExpiry: false},
	})
	if len(cmp.NoExpiry) != 1 || cmp.NoExpiry[0] != "alice" {
		t.Fatalf("NoExpiry = %q", cmp.NoExpiry)
	}
	huge := token(map[string]any{
		"sub": "6", "blob": strings.Repeat("A", 300000),
	}, nil)
	if _, _, ok := DecodeJWT(huge); ok {
		t.Fatal("oversized payload segment accepted")
	}
}
