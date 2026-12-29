package jwtclaims

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane H: the Token and JWT
// Authorization schemes (DRF-style Token, JWT-scheme
// stacks) carried the identity's own JWT past the claim
// inventory, and memberships/abilities/team_id/
// is_moderator/staff claims plus login/handle subject
// claims carried authorisation/identity weight the
// vocabulary missed. Tokens are assembled at runtime.
func TestReview20261229SchemesAndVocabulary(t *testing.T) {
	enc := func(s string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(s))
	}
	sig := strings.Repeat("s", 8)
	token := enc(`{"alg":"HS256","typ":"JWT"}`) + "." +
		enc(`{"login":"alice","memberships":["ops"],"abilities":["edit"],`+
			`"team_id":"t1","is_moderator":true,"staff":true,"exp":9999999999}`) +
		"." + sig
	for _, scheme := range []string{"Bearer", "Token", "JWT"} {
		inv := InventoryForIdentity(models.Identity{
			Label:       "alice",
			AuthHeaders: map[string]string{"Authorization": scheme + " " + token},
		})
		if inv == nil {
			t.Errorf("scheme %s: no inventory", scheme)
			continue
		}
		for _, want := range []string{
			"memberships", "abilities", "team_id", "is_moderator", "staff",
		} {
			if !containsStr(inv.AuthzClaims, want) {
				t.Errorf("scheme %s: authz %v missing %s", scheme, inv.AuthzClaims, want)
			}
		}
		if !containsStr(inv.IDClaims, "login") {
			t.Errorf("scheme %s: id claims %v missing login", scheme, inv.IDClaims)
		}
	}
	// Positive control: a Basic scheme is not a JWT
	// carrier and stays uninventoried.
	if inv := InventoryForIdentity(models.Identity{
		Label:       "alice",
		AuthHeaders: map[string]string{"Authorization": "Basic " + token},
	}); inv != nil {
		t.Errorf("Basic scheme inventoried: %+v", inv)
	}
}
