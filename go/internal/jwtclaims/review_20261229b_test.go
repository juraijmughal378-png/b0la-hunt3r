package jwtclaims

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane AC second pass: duplicate
// Authorization headers merged by a proxy into one
// comma-joined value (Basic …, Bearer <jwt>), and a
// doubled scheme word (Bearer Bearer <jwt>), carried
// the identity's own JWT past the claim inventory.
// Tokens are assembled at runtime.
func TestReview20261229bMergedAuthorization(t *testing.T) {
	enc := func(s string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(s))
	}
	sig := strings.Repeat("s", 8)
	token := enc(`{"alg":"HS256"}`) + "." +
		enc(`{"sub":"u1","role":"admin","exp":9999999999}`) + "." + sig
	for name, header := range map[string]string{
		"comma merged":   "Basic " + strings.Repeat("x", 8) + ", Bearer " + token,
		"duplicate pair": "Bearer " + token + ", Bearer " + token,
		"doubled scheme": "Bearer Bearer " + token,
		// Positive control: plain Bearer still fires.
		"plain": "Bearer " + token,
	} {
		inv := InventoryForIdentity(models.Identity{
			Label:       "alice",
			AuthHeaders: map[string]string{"Authorization": header},
		})
		if inv == nil || !containsStr(inv.AuthzClaims, "role") {
			t.Errorf("%s: inventory = %+v, want role claim", name, inv)
		}
	}
	// A Basic-only merged value stays uninventoried.
	if inv := InventoryForIdentity(models.Identity{
		Label:       "alice",
		AuthHeaders: map[string]string{"Authorization": "Basic " + token},
	}); inv != nil {
		t.Errorf("Basic scheme inventoried: %+v", inv)
	}
}
