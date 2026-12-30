package jwtclaims

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane CF wave11 2026-12-30 second pass: an identity label
// carrying a credential pair (token=…, secret:…) or an
// encoded address/credential (alice%40…, sk%5Flive_…)
// printed verbatim, although the plain spellings redact
// and headerpolicy already decodes encoded labels.
func TestReview20261230bCredentialPairAndEncodedLabel(t *testing.T) {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	p := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1","role":"user"}`))
	for _, label := range []string{
		"token=hunter2x", "secret:hunter2x", "api_key=hunter2x",
		"bob:secret-hunter2x", "alice%40example.test",
		"sk%5Flive_abcdefghij",
	} {
		inv := InventoryForIdentity(models.Identity{
			Label:       label,
			AuthHeaders: map[string]string{"Authorization": "Bearer " + h + "." + p + ".sig"},
		})
		if inv == nil || inv.IdentityLabel != "{redacted}" ||
			strings.Contains(inv.IdentityLabel, "hunter2x") {
			t.Errorf("label %q recorded as %+v, want {redacted}", label, inv)
		}
	}
	// Positive controls: ordinary labels survive.
	for _, label := range []string{"alice", "task-force"} {
		inv := InventoryForIdentity(models.Identity{
			Label:       label,
			AuthHeaders: map[string]string{"Authorization": "Bearer " + h + "." + p + ".sig"},
		})
		if inv == nil || inv.IdentityLabel != label {
			t.Errorf("ordinary label %q recorded as %+v", label, inv)
		}
	}
}
