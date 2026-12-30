package jwtclaims

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane T wave3 2026-12-30: a distinctive credential prefix
// glued after other text ("alice:sk_live_…", claim name
// "xsk_live_…") printed verbatim because the prefix check
// required a separator boundary — a boundary only the
// ambiguous short prefixes ("sk-", "akia") need, since
// "task-force" contains "sk-". A password-bearing label
// likewise printed its value.
func TestReview20261230GluedCredentialPrefixRedacted(t *testing.T) {
	mk := func(label, payload string) *models.JwtClaimInventory {
		h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
		p := base64.RawURLEncoding.EncodeToString([]byte(payload))
		return InventoryForIdentity(models.Identity{
			Label:       label,
			AuthHeaders: map[string]string{"Authorization": "Bearer " + h + "." + p + ".sig"},
		})
	}
	for _, label := range []string{
		"alice:sk_live_abcdefghij", "xsk_live_abcdefghij",
		"bob:password-hunter2x",
	} {
		inv := mk(label, `{"sub":"1","role":"user"}`)
		if inv == nil || strings.Contains(inv.IdentityLabel, "sk_live") ||
			strings.Contains(inv.IdentityLabel, "hunter2x") {
			t.Errorf("label %q recorded as %+v, want redacted", label, inv)
		}
	}
	inv := mk("alice", `{"sub":"1","xsk_live_abcdefghij":"v","role":"user"}`)
	for _, c := range inv.Claims {
		if strings.Contains(c.Path, "sk_live") {
			t.Errorf("claim name leaked: %+v", inv.Claims)
		}
	}
	// Positive controls: ordinary label/claims survive,
	// including the "sk-" inside "task-force".
	inv = mk("task-force", `{"sub":"1","role":"user"}`)
	if inv.IdentityLabel != "task-force" || len(inv.AuthzClaims) != 1 {
		t.Errorf("ordinary inventory changed: %+v", inv)
	}
}
