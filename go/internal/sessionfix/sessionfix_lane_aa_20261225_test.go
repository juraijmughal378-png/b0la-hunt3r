package sessionfix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave5 lane AA (2026-12-25): logon/sign-on, the token
// endpoint pairs and PUT/PATCH session creation are
// login successes for rotation judgement, and
// logoff/sign-off are logouts. Before the fix every one
// of these produced no entry at all.
func TestLaneAA20261225LoginLogoutShapes(t *testing.T) {
	sessionCookie := []models.HeaderRecord{{
		Name: "Set-Cookie", Present: true,
		Cookies: []models.CookieFlags{{SessionLike: true}},
	}}
	noCookie := []models.HeaderRecord{}
	preAuth := models.Exchange{
		Method: "GET", URL: "https://app.example/", Status: 200,
		IdentityLabel: "alice", ResponseHeaders: sessionCookie,
	}
	logins := []struct{ method, url string }{
		{"POST", "https://app.example/logon"},
		{"POST", "https://app.example/sign-on"},
		{"POST", "https://app.example/oauth/token"},
		{"POST", "https://app.example/auth/token"},
		{"POST", "https://app.example/oauth2/token"},
		{"PUT", "https://app.example/session"},
		{"PATCH", "https://app.example/auth"},
	}
	for _, tc := range logins {
		login := models.Exchange{
			Method: tc.method, URL: tc.url, Status: 200,
			IdentityLabel: "alice", ResponseHeaders: noCookie,
		}
		found := false
		for _, e := range Analyze([]models.Exchange{preAuth, login}) {
			if e.Verdict == VerdictNoRotation && e.Loud {
				found = true
			}
		}
		if !found {
			t.Errorf("%s %s: no loud no-rotation verdict", tc.method, tc.url)
		}
	}
	for _, url := range []string{
		"https://app.example/logoff",
		"https://app.example/sign-off",
	} {
		logout := models.Exchange{
			Method: "POST", URL: url, Status: 200,
			IdentityLabel: "alice", ResponseHeaders: noCookie,
		}
		found := false
		for _, e := range Analyze([]models.Exchange{preAuth, logout}) {
			if e.Verdict == VerdictLogoutNoClr && e.Loud {
				found = true
			}
		}
		if !found {
			t.Errorf("POST %s: no loud logout-no-clear verdict", url)
		}
	}
	// GET /login stays the login page, not a success.
	page := models.Exchange{
		Method: "GET", URL: "https://app.example/login", Status: 200,
		IdentityLabel: "alice", ResponseHeaders: noCookie,
	}
	for _, e := range Analyze([]models.Exchange{preAuth, page}) {
		if e.Verdict == VerdictNoRotation {
			t.Errorf("GET /login judged a login success: %+v", e)
		}
	}
}
