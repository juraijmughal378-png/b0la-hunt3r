package cookieprefix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-25 guard sample 3: cross-origin aggregation.
// The template is path-only; before the origin key, the
// same path on different hosts/schemes merged into one
// entry, pooling identities, hits and broken-rule shapes.
func TestGuardSample3CrossOrigin20261225(t *testing.T) {
	host := func(secure bool) []models.HeaderRecord {
		return []models.HeaderRecord{{Name: "set-cookie", Present: true,
			Cookies: []models.CookieFlags{{Prefix: "host", Secure: secure, PathRoot: true}}}}
	}
	ex := func(id, url string, secure bool) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: "GET", URL: url,
			Status: 200, ResponseHeaders: host(secure)}
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "https://a.test/login", false),
		ex("alice", "https://a.test:443/login", false),
		ex("bob", "https://b.test/login", false),
		ex("carol", "http://a.test/login", true),
	})
	if len(entries) != 3 {
		t.Fatalf("cross-origin merge: %+v", entries)
	}
	for _, e := range entries {
		if len(e.Identities) != 1 {
			t.Errorf("identities pooled across origins: %+v", e)
		}
		// The plaintext-http entry carries insecure-transport;
		// it must not pool onto the https entries' shapes.
		for _, s := range e.Shapes {
			if s == "insecure-transport" && e.Identities[0] != "carol" {
				t.Errorf("insecure shape pooled across origins: %+v", e)
			}
		}
	}
}
