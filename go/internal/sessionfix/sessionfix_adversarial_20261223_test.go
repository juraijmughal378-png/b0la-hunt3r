package sessionfix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AB 2026-12-23: session-carrier name=value segments
// with short values must not print the value.
func TestAdversarialSessionCarrierPairNotPrinted(t *testing.T) {
	for _, seg := range []string{
		"jsessionid=SHORTSECRET", "PHPSESSID=SHORTSECRET",
		"asp.net_sessionid=SHORTSECRET", "connect.sid=SHORTSECRET",
		"auth_token=SHORTSECRET", "access_token=SHORTSECRET",
		"bearer=SHORTSECRET", "jwt=SHORTSECRET",
		"client_secret=SHORTSECRET", "laravel_session=SHORTSECRET",
		"jsessionid:SHORTSECRET",
	} {
		out := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200,
				URL:             "https://api.example.test/login/" + seg + "?sid=abc123",
				ResponseHeaders: noHeaders()},
		})
		if len(out) == 0 {
			t.Fatalf("%s no entries", seg)
		}
		for _, e := range out {
			if strings.Contains(e.Template, "SHORTSECRET") ||
				strings.Contains(e.Detail(), "SHORTSECRET") {
				t.Fatalf("%s leaked: template=%q detail=%q", seg, e.Template, e.Detail())
			}
		}
	}
}

// A logout clearing cookie is not a plantable pre-auth
// session supply for the next login.
func TestAdversarialLogoutClearNotPreAuthSupply(t *testing.T) {
	by := hard13Verdicts(Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/logout", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "POST", Status: 302,
			URL: "https://api.example.test/login", ResponseHeaders: noHeaders()},
	}))
	if _, ok := by[VerdictNoRotation]; ok {
		t.Fatalf("logout clearing cookie convicted login as no-rotation: %+v", by)
	}
	if _, ok := by[VerdictTokenLogin]; !ok {
		t.Fatalf("want token-login quiet shape: %+v", by)
	}
}

// Dot segments and backslash separators resolve to the
// same login route/template as the plain spelling.
func TestAdversarialDotAndBackslashLoginRoute(t *testing.T) {
	for _, u := range []string{
		"https://api.example.test/x/../login",
		"/api\\login",
	} {
		out := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", Status: 200,
				URL: u, ResponseHeaders: sessionCookie()},
		})
		found := false
		for _, e := range out {
			if e.Verdict == VerdictRotation {
				found = true
				if strings.Contains(e.Template, "..") || strings.Contains(e.Template, "\\") {
					t.Fatalf("%s template not resolved: %q", u, e.Template)
				}
			}
		}
		if !found {
			t.Fatalf("%s not recognised as login rotation: %+v", u, out)
		}
	}
}
