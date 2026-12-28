package cookieprefix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 wave AM second pass: the wave-G
// user:password template fix left the same pair
// leaking through identity labels, through the equals
// spelling, and through hyphen/underscore passwords;
// a hand-built backslash template also printed it.
func TestReview20261228b(t *testing.T) {
	hdr := []models.HeaderRecord{{Name: "set-cookie", Present: true,
		Cookies: []models.CookieFlags{{Prefix: "host", PathRoot: true}}}}
	ex := func(id, url string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: "GET", URL: url,
			Status: 200, ResponseHeaders: hdr}
	}
	for _, tc := range []struct{ id, url string }{
		{"alice:huntersecret", "https://a.test/login"},
		{"alice=huntersecret", "https://a.test/login"},
		{"alice", "https://a.test/login/alice=huntersecret"},
		{"alice", "https://a.test/login/alice:hunter-secret"},
		{"alice", "https://a.test/login/alice:hunter_secret"},
	} {
		entries := Analyze([]models.Exchange{ex(tc.id, tc.url)})
		joined := ""
		if len(entries) == 1 {
			joined = entries[0].Template + strings.Join(entries[0].Identities, ",") +
				entries[0].Detail()
		}
		if len(entries) != 1 || strings.Contains(joined, "hunter") {
			t.Errorf("user:password pair leaked (%q %q): %+v", tc.id, tc.url, entries)
		}
	}
	// A hand-built entry's backslash template gets the
	// same scrubbing Analyze applies to recorded paths.
	hand := Entry{Template: `\login\alice:huntersecret`, Method: "GET",
		Verdict: VerdictHostOK, Shapes: []string{"host-contract-kept"}}
	if strings.Contains(hand.Detail(), "huntersecret") {
		t.Errorf("hand-built backslash template leaked: %s", hand.Detail())
	}
	// Controls: short colon route pairs, short equals
	// pairs and ordinary identities/routes survive.
	entries := Analyze([]models.Exchange{
		ex("alice", "https://a.test/en:us/monkey=banana/password-reset")})
	if len(entries) != 1 || entries[0].Template != "/en:us/monkey=banana/password-reset" ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Errorf("ordinary route/identity redacted: %+v", entries)
	}
}
