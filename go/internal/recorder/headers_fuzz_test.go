package recorder

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const fuzzSecret = "planted-secret-value"

// FuzzSanitizeHeadersNeverLeaksSecrets: arbitrary header
// records carrying a planted secret in the value and in
// the cookie SameSite field. After sanitisation the secret
// may survive only inside an allowlisted header's value
// (policy values are stored by design); cookie flags may
// exist only on set-cookie and SameSite must be a category.
func FuzzSanitizeHeadersNeverLeaksSecrets(f *testing.F) {
	f.Add("authorization", "Bearer ")
	f.Add("cache-control", "public")
	f.Add("set-cookie", "session=")
	f.Add("x-novel-header", "")
	f.Fuzz(func(t *testing.T, name, value string) {
		in := []models.HeaderRecord{{
			Name: name, Present: true, Value: value + fuzzSecret,
			Cookies: []models.CookieFlags{
				{SessionLike: true, SameSite: fuzzSecret},
			},
		}}
		for _, rec := range SanitizeHeaders(in) {
			if strings.Contains(rec.Value, fuzzSecret) && !ValueAllowlisted(rec.Name) {
				t.Fatalf("secret survived on non-allowlisted %q: %q", rec.Name, rec.Value)
			}
			if rec.Name != "set-cookie" && len(rec.Cookies) != 0 {
				t.Fatalf("cookie flags on %q", rec.Name)
			}
			for _, c := range rec.Cookies {
				switch c.SameSite {
				case "", "lax", "strict", "none", "invalid":
				default:
					t.Fatalf("samesite not a category: %q", c.SameSite)
				}
			}
			if rec.Name != strings.ToLower(rec.Name) {
				t.Fatalf("name not lower-cased: %q", rec.Name)
			}
		}
		// Raw Set-Cookie parsing likewise retains nothing.
		flags := parseSetCookie("session=" + fuzzSecret +
			"; SameSite=" + fuzzSecret + "; Path=/" + fuzzSecret)
		if strings.Contains(flags.SameSite, fuzzSecret) {
			t.Fatalf("parseSetCookie retained secret: %+v", flags)
		}
	})
}

// TestSanitizeHeadersPropertyRandomSecrets is the
// deterministic property companion: random header names
// (allowlisted, secret-bearing, novel, malformed) with
// random secret values — a secret value must never survive
// on a non-allowlisted header, and no cookie field may
// carry one.
func TestSanitizeHeadersPropertyRandomSecrets(t *testing.T) {
	rng := rand.New(rand.NewSource(20261210))
	names := []string{
		"authorization", "cookie", "set-cookie", "x-api-key",
		"cache-control", "content-type", "origin",
		"strict-transport-security", "permissions-policy",
		"content-security-policy", "location", "x-novel-auth",
		"Bad Name", "", "x-custom-token",
	}
	for trial := 0; trial < 500; trial++ {
		secret := fuzzSecret + "-" + string(rune('a'+rng.Intn(26)))
		var in []models.HeaderRecord
		for i := 0; i < 8; i++ {
			in = append(in, models.HeaderRecord{
				Name:    names[rng.Intn(len(names))],
				Present: true,
				Value:   secret,
				Cookies: []models.CookieFlags{
					{SessionLike: rng.Intn(2) == 0, SameSite: secret},
				},
			})
		}
		for _, rec := range SanitizeHeaders(in) {
			if strings.Contains(rec.Value, secret) && !ValueAllowlisted(rec.Name) {
				t.Fatalf("trial %d: secret on %q", trial, rec.Name)
			}
			for _, c := range rec.Cookies {
				if strings.Contains(c.SameSite, secret) {
					t.Fatalf("trial %d: secret in samesite", trial)
				}
			}
		}
	}
}
