package sessionfix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 13 (2026-12-16).

func hard13Verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

// A session cookie first set after the login (the deferred
// rotation on the next page) is not a pre-auth cookie, and
// one first set after logout does not make that logout
// loud. Recordings are in order.
func TestHardeningCookieEvidenceMustPrecede(t *testing.T) {
	by := hard13Verdicts(Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 302,
			URL: "https://api.example.test/login", ResponseHeaders: noHeaders()},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/dashboard", ResponseHeaders: sessionCookie()},
	}))
	if _, ok := by[VerdictNoRotation]; ok {
		t.Fatalf("post-login cookie convicted as pre-auth: %+v", by)
	}
	by = hard13Verdicts(Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/logout", ResponseHeaders: noHeaders()},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/", ResponseHeaders: sessionCookie()},
	}))
	if e, ok := by[VerdictLogoutNoClr]; !ok || e.Loud {
		t.Fatalf("post-logout cookie made logout loud: %+v", by)
	}
}

// Host pairing folds default ports and trailing dots, and
// an unknown (relative-URL) host never pairs.
func TestHardeningHostCanonicalisation(t *testing.T) {
	by := hard13Verdicts(Analyze([]models.Exchange{
		{IdentityLabel: "anonymous", Method: "GET", Status: 200,
			URL: "https://api.example.test.:443/login", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "POST", Status: 302,
			URL: "https://api.example.test/login", ResponseHeaders: noHeaders()},
	}))
	if _, ok := by[VerdictNoRotation]; !ok {
		t.Fatalf("canonical same host did not pair: %+v", by)
	}
	by = hard13Verdicts(Analyze([]models.Exchange{
		{IdentityLabel: "anonymous", Method: "GET", Status: 200,
			URL: "/login", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "POST", Status: 302,
			URL: "/login", ResponseHeaders: noHeaders()},
	}))
	if _, ok := by[VerdictNoRotation]; ok {
		t.Fatalf("unknown host paired with itself: %+v", by)
	}
}

// Session-ID URL shapes: matrix variants, semicolon query
// separators and framework names count; an empty value is
// not an ID.
func TestHardeningSessionIDURLShapes(t *testing.T) {
	for _, rawURL := range []string{
		"https://api.example.test/a;PHPSESSID=FAKE",
		"https://api.example.test/a;sid=FAKE",
		"https://api.example.test/a?x=1;sid=FAKE",
		"https://api.example.test/a?connect.sid=FAKE",
		"https://api.example.test/a?ASP.NET_SessionId=FAKE",
		"https://api.example.test/a?session-id=FAKE",
	} {
		got := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200, URL: rawURL}})
		if len(got) != 1 || got[0].Verdict != VerdictIDInURL {
			t.Fatalf("url %s entries = %+v", rawURL, got)
		}
	}
	for _, rawURL := range []string{
		"https://api.example.test/a?sid=",
		"https://api.example.test/a?sid",
		"https://api.example.test/a#sid=FAKE",
	} {
		if got := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200, URL: rawURL}}); len(got) != 0 {
			t.Fatalf("url %s flagged %+v", rawURL, got)
		}
	}
}

// POST /session and POST /auth are login-shaped, DELETE
// /session is logout-shaped, and only a session-like cookie
// on logout is the clearing shape (an analytics cookie
// clears nothing).
func TestHardeningLoginLogoutShapesAndClearing(t *testing.T) {
	for _, rawURL := range []string{
		"https://api.example.test/session",
		"https://api.example.test/api/auth",
	} {
		by := hard13Verdicts(Analyze([]models.Exchange{
			{IdentityLabel: "anonymous", Method: "GET", Status: 200,
				URL: "https://api.example.test/", ResponseHeaders: sessionCookie()},
			{IdentityLabel: "alice", Method: "POST", Status: 200,
				URL: rawURL, ResponseHeaders: noHeaders()},
		}))
		if _, ok := by[VerdictNoRotation]; !ok {
			t.Fatalf("login shape %s entries = %+v", rawURL, by)
		}
	}
	by := hard13Verdicts(Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "DELETE", Status: 200,
			URL: "https://api.example.test/session", ResponseHeaders: plainCookie()},
	}))
	if e, ok := by[VerdictLogoutNoClr]; !ok || !e.Loud {
		t.Fatalf("DELETE /session with analytics cookie: %+v", by)
	}
	if _, ok := by[VerdictLogoutClear]; ok {
		t.Fatalf("analytics cookie counted as clearing: %+v", by)
	}
}
