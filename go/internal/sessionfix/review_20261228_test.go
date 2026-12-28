package sessionfix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: an OAuth/OIDC/SAML callback is where
// the privilege change lands (code exchange, session
// issued), yet only POST login/session routes were judged
// — a GET /auth/callback keeping the pre-auth session was
// invisible to the rotation inventory.
func TestReviewAuthCallbackRotation(t *testing.T) {
	for _, callback := range []string{
		"https://api.example.test/auth/callback?code=abc",
		"https://api.example.test/oauth2/callback",
		"https://api.example.test/saml/callback",
	} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "anonymous", Method: "GET", Status: 200,
				URL: "https://api.example.test/login", ResponseHeaders: sessionCookie()},
			{IdentityLabel: "alice", Method: "GET", Status: 302,
				URL: callback, ResponseHeaders: noHeaders()},
		})
		if e, ok := verdicts(entries)[VerdictNoRotation]; !ok || !e.Loud {
			t.Errorf("callback %s: got %+v, want loud no-rotation", callback, entries)
		}
	}
	// Positive control: a callback that sets a fresh session
	// cookie is rotation observed.
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 302,
			URL: "https://api.example.test/auth/callback", ResponseHeaders: sessionCookie()},
	})
	if _, ok := verdicts(entries)[VerdictRotation]; !ok {
		t.Errorf("rotating callback not credited: %+v", entries)
	}
	// Negative control: a payment/webhook callback is not a
	// login, whatever cookie it sets or omits.
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "anonymous", Method: "GET", Status: 200,
			URL: "https://api.example.test/login", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/payment/callback", ResponseHeaders: noHeaders()},
	})
	if _, ok := verdicts(entries)[VerdictNoRotation]; ok {
		t.Errorf("payment callback judged a login: %+v", entries)
	}
}
