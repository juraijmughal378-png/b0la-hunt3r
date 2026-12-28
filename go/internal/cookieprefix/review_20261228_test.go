package cookieprefix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 wave G audit: credential-prefixed identity
// leakage and user:password-shaped template segments.
func TestReview20261228(t *testing.T) {
	hdr := []models.HeaderRecord{{Name: "set-cookie", Present: true,
		Cookies: []models.CookieFlags{{Prefix: "host", PathRoot: true}}}}
	ex := func(id, url string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: "GET", URL: url,
			Status: 200, ResponseHeaders: hdr}
	}
	// A credential name glued to a value is not an
	// identity label that may print.
	entries := Analyze([]models.Exchange{
		ex("token-abcdefghij", "https://a.test/login")})
	if len(entries) != 1 || strings.Contains(strings.Join(entries[0].Identities, ","), "abcdefghij") ||
		strings.Contains(entries[0].Detail(), "abcdefghij") {
		t.Errorf("credential-prefixed identity leaked: %+v", entries)
	}
	// A user:password-shaped path segment must not print
	// the password half merely because the user half is
	// not literally "user"/"root".
	entries = Analyze([]models.Exchange{
		ex("alice", "https://a.test/login/alice:huntersecret")})
	if len(entries) != 1 || strings.Contains(entries[0].Template, "huntersecret") ||
		strings.Contains(entries[0].Detail(), "huntersecret") {
		t.Errorf("user:password segment leaked: %+v", entries)
	}
	// Controls: short colon route pairs and ordinary
	// identities/routes survive.
	entries = Analyze([]models.Exchange{
		ex("alice", "https://a.test/en:us/password-reset")})
	if len(entries) != 1 || entries[0].Template != "/en:us/password-reset" ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Errorf("ordinary route/identity redacted: %+v", entries)
	}
}
