package jwtclaims

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane AU third pass: an alg carried
// as a JSON array (["none"], ["HS256","none"])
// inventoried with algorithm "other", hiding the
// unsigned shape a coercing verifier reads — the same
// array spelling jwtalg now judges. A plain array alg
// records its element; tokens are assembled at
// runtime.
func TestReview20261229cArrayAlg(t *testing.T) {
	enc := func(s string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(s))
	}
	sig := strings.Repeat("s", 8)
	mk := func(header string) string {
		return enc(header) + "." +
			enc(`{"sub":"u1","role":"admin","exp":9999999999}`) + "." + sig
	}
	for header, want := range map[string]string{
		`{"alg":["none"]}`:         "none",
		`{"alg":["HS256","none"]}`: "none",
		`{"alg":[["none"]]}`:       "none",
		`{"alg":["HS256"]}`:        "HS256",
		// Positive control: plain alg still records.
		`{"alg":"HS256"}`: "HS256",
	} {
		inv := InventoryForIdentity(models.Identity{
			Label:       "alice",
			AuthHeaders: map[string]string{"Authorization": "Bearer " + mk(header)},
		})
		if inv == nil || inv.Algorithm != want {
			t.Errorf("header %s: inventory = %+v, want algorithm %s", header, inv, want)
		}
	}
}
