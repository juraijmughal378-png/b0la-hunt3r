package jwtclaims

import (
	"encoding/base64"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane O 2026-12-25: a homoglyph alg key ("аlg":"none")
// recorded no algorithm, and case/homoglyph exp spellings
// were invisible to HasExpiry.
func TestHomoglyphAlgAndExpiry20261225(t *testing.T) {
	mk := func(header, payload string) *models.JwtClaimInventory {
		tok := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." +
			base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".sig"
		return InventoryForIdentity(models.Identity{Label: "alice",
			AuthHeaders: map[string]string{"Authorization": "Bearer " + tok}})
	}
	if inv := mk("{\"аlg\":\"none\"}", `{"sub":"1"}`); inv == nil ||
		inv.Algorithm != "none" {
		t.Errorf("homoglyph alg none recorded as %+v", inv)
	}
	if inv := mk(`{"alg":"HS256"}`, `{"EXP":9999999999}`); !inv.HasExpiry {
		t.Error("EXP spelling not counted as expiry")
	}
	if inv := mk(`{"alg":"HS256"}`, "{\"еxp\":9999999999}"); !inv.HasExpiry {
		t.Error("homoglyph exp spelling not counted as expiry")
	}
	if inv := mk(`{"alg":"HS256"}`,
		`{"exp":9999999999,"EXP":0}`); inv.HasExpiry {
		t.Error("dead EXP spelling beside live exp must keep NoExpiry")
	}
}
