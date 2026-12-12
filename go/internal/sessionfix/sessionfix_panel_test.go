package sessionfix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Panel review 2026-12-12 (Gemini): a cookie-less logout
// on a token-auth host is the expected shape, not a flaw.
// Loud is reserved for hosts where a session-like cookie
// was actually observed being set.
func TestLogoutNoClearLoudOnlyOnSessionCookieHost(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Cookie-session host: session cookie set at login,
		// logout clears nothing -> loud.
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://cookie.example.test/login", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://cookie.example.test/logout", ResponseHeaders: noHeaders()},
		// Token host: no session cookie anywhere, logout
		// clears nothing -> quiet inventory.
		{IdentityLabel: "bob", Method: "POST", Status: 200,
			URL: "https://token.example.test/logout", ResponseHeaders: noHeaders()},
	})
	var loud, quiet int
	for _, e := range entries {
		if e.Verdict != VerdictLogoutNoClr {
			continue
		}
		if e.Loud {
			loud++
		} else {
			quiet++
		}
	}
	if loud != 1 || quiet != 1 {
		t.Fatalf("logout entries loud=%d quiet=%d: %+v", loud, quiet, entries)
	}
}
