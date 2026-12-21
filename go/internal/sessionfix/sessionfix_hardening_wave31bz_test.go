package sessionfix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave31-BZ reviewer second pass. Fake values only.

// CamelCase/generic-suffix and double-extension login and
// logout routes are judged; lookalikes stay unjudged.
func TestWave31BZRouteShapes(t *testing.T) {
	for _, path := range []string{
		"/loginUser", "/authenticateUser", "/signInPage",
		"/login.php.json", "/user/loginForm",
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:             "https://api.example.test" + path,
			ResponseHeaders: noHeaders(),
		}})
		if _, ok := verdicts(entries)[VerdictTokenLogin]; !ok {
			t.Fatalf("%s not judged login: %+v", path, entries)
		}
	}
	for _, path := range []string{"/logoutUser", "/signOutPage"} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:             "https://api.example.test" + path,
			ResponseHeaders: noHeaders(),
		}})
		if _, ok := verdicts(entries)[VerdictLogoutNoClr]; !ok {
			t.Fatalf("%s not judged logout: %+v", path, entries)
		}
	}
	for _, path := range []string{
		"/login-history", "/loginAttempts", "/catalogin",
		"/logout-history",
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:             "https://api.example.test" + path,
			ResponseHeaders: noHeaders(),
		}})
		if len(entries) != 0 {
			t.Fatalf("lookalike %s judged: %+v", path, entries)
		}
	}
}

// Framework session carriers in the URL are session IDs;
// values never print.
func TestWave31BZFrameworkSessionParams(t *testing.T) {
	for _, rawURL := range []string{
		"https://api.example.test/a?ci_session=fakevalue",
		"https://api.example.test/a?rack.session=fakevalue",
		"https://api.example.test/a?koa:sess=fakevalue",
		"https://api.example.test/a?sails.sid=fakevalue",
		"https://api.example.test/a?CAKEPHP=fakevalue",
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: rawURL}})
		if e, ok := verdicts(entries)[VerdictIDInURL]; !ok || !e.Loud {
			t.Fatalf("%s missed: %+v", rawURL, entries)
		}
		if strings.Contains(h19All(entries), "fakevalue") {
			t.Fatalf("value leaked for %s", rawURL)
		}
	}
}

// A logout that sets only an analytics cookie on a
// session-cookie host is loud, and Detail/shape say
// "no session cookie", not the false "no Set-Cookie".
func TestWave31BZLogoutAnalyticsCookieDetail(t *testing.T) {
	analytics := []models.HeaderRecord{{
		Name: "Set-Cookie", Present: true,
		Cookies: []models.CookieFlags{{SessionLike: false}},
	}}
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:             "https://api.example.test/account",
			ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:             "https://api.example.test/logout",
			ResponseHeaders: analytics},
	})
	e, ok := verdicts(entries)[VerdictLogoutNoClr]
	if !ok || !e.Loud {
		t.Fatalf("analytics-only logout not loud: %+v", entries)
	}
	if strings.Contains(e.Detail(), "no Set-Cookie") ||
		!strings.Contains(e.Detail(), "no session cookie") {
		t.Fatalf("detail inaccurate: %q", e.Detail())
	}
	for _, shape := range e.Shapes {
		if shape == "no-set-cookie" {
			t.Fatalf("stale shape: %v", e.Shapes)
		}
	}
}

// Hand-built Detail entries are bounded: duplicate and
// excess identities/statuses/shapes do not print unbounded,
// negative hits clamp.
func TestWave31BZDetailBounded(t *testing.T) {
	ids := make([]string, 0, 100)
	for i := 0; i < 100; i++ {
		ids = append(ids, "alice")
	}
	e := Entry{Method: "GET", Template: "/logout",
		Verdict: VerdictLogoutNoClr, Loud: true, Hits: -3,
		Identities: ids, Statuses: make([]int, 100),
		Shapes: []string{"sid", "sid"}}
	d := e.Detail()
	if strings.Count(d, "alice") != 1 {
		t.Fatalf("identities not deduped: %q", d)
	}
	if !strings.Contains(d, "0 hit(s)") {
		t.Fatalf("negative hits not clamped: %q", d)
	}
	if len(d) > 600 {
		t.Fatalf("detail unbounded (%d chars): %q", len(d), d)
	}
}
