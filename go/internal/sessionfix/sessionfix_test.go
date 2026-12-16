package sessionfix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func sessionCookie() []models.HeaderRecord {
	return []models.HeaderRecord{{
		Name: "set-cookie", Present: true,
		Cookies: []models.CookieFlags{{SessionLike: true, Secure: true, HTTPOnly: true, SameSite: "lax"}},
	}}
}

func plainCookie() []models.HeaderRecord {
	return []models.HeaderRecord{{
		Name: "set-cookie", Present: true,
		Cookies: []models.CookieFlags{{SessionLike: false}},
	}}
}

func noHeaders() []models.HeaderRecord {
	return []models.HeaderRecord{{Name: "content-type", Present: true, Value: "application/json"}}
}

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func TestNoRotationWhenPreAuthCookieSurvivesLogin(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "anonymous", Method: "GET", Status: 200,
			URL: "https://api.example.test/login", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "POST", Status: 302,
			URL: "https://api.example.test/login", ResponseHeaders: noHeaders()},
	})
	by := verdicts(entries)
	e, ok := by[VerdictNoRotation]
	if !ok || !e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if !strings.Contains(e.Detail(), "fixation") {
		t.Fatalf("detail = %s", e.Detail())
	}
}

func TestRotationObserved(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "anonymous", Method: "GET", Status: 200,
			URL: "https://api.example.test/login", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/login", ResponseHeaders: sessionCookie()},
	})
	by := verdicts(entries)
	if _, ok := by[VerdictNoRotation]; ok {
		t.Fatalf("rotation misjudged as fixation: %+v", entries)
	}
	e, ok := by[VerdictRotation]
	if !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestTokenLoginWhenNoCookieAnywhere(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/auth/login", ResponseHeaders: noHeaders()},
	})
	by := verdicts(entries)
	e, ok := by[VerdictTokenLogin]
	if !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestPreAuthCookieOnOtherHostDoesNotConvict(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "anonymous", Method: "GET", Status: 200,
			URL: "https://other.example.test/login", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/login", ResponseHeaders: noHeaders()},
	})
	by := verdicts(entries)
	if _, ok := by[VerdictNoRotation]; ok {
		t.Fatalf("cross-host pre-auth cookie convicted: %+v", entries)
	}
	if _, ok := by[VerdictTokenLogin]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNonSessionCookieOnLoginIsNotRotation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "anonymous", Method: "GET", Status: 200,
			URL: "https://api.example.test/", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/signin", ResponseHeaders: plainCookie()},
	})
	by := verdicts(entries)
	if _, ok := by[VerdictNoRotation]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestRefusedLoginIsNotJudged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "anonymous", Method: "GET", Status: 200,
			URL: "https://api.example.test/login", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "POST", Status: 401,
			URL: "https://api.example.test/login", ResponseHeaders: noHeaders()},
	})
	if len(entries) != 0 {
		t.Fatalf("refused login judged: %+v", entries)
	}
}

func TestSessionIDInURL(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/account;jsessionid=ABC123"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/orders?PHPSESSID=xyz&page=2"},
		{IdentityLabel: "alice", Method: "GET", Status: 404,
			URL: "https://api.example.test/gone?sid=xyz"},
	})
	by := verdicts(entries)
	e, ok := by[VerdictIDInURL]
	if !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// Two served templates, refused one excluded; values
	// never recorded.
	for _, en := range entries {
		if strings.Contains(en.Detail()+en.Template, "ABC123") ||
			strings.Contains(en.Detail()+en.Template, "xyz") {
			t.Fatalf("session value leaked: %+v", en)
		}
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestLogoutShapes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/logout", ResponseHeaders: noHeaders()},
		{IdentityLabel: "bob", Method: "GET", Status: 302,
			URL: "https://api.example.test/signout", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "carol", Method: "POST", Status: 200,
			URL: "https://api.example.test/account/logout"},
	})
	by := verdicts(entries)
	// No session cookie was observed on this host, so the
	// cookie-less logout is quiet inventory (panel guard);
	// the loud shape is pinned in the panel test.
	if e, ok := by[VerdictLogoutNoClr]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictLogoutClear]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictUnjudgeable]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestLoginUnjudgeableWithoutHeaders(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/login"},
	})
	by := verdicts(entries)
	e, ok := by[VerdictUnjudgeable]
	if !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestGroupingAndSort(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "bob", Method: "POST", Status: 200,
			URL: "https://api.example.test/login", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/login", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/account?sid=1"},
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	// Loud first.
	if !entries[0].Loud || entries[0].Verdict != VerdictIDInURL {
		t.Fatalf("sort = %+v", entries)
	}
	if entries[1].Hits != 2 || len(entries[1].Identities) != 2 {
		t.Fatalf("grouping = %+v", entries[1])
	}
}

func TestEmptyAndMalformed(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil = %+v", got)
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200, URL: "://bad url"},
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: ""},
	})
	for _, e := range got {
		if e.Template == "" {
			t.Fatalf("empty template: %+v", e)
		}
	}
}
