package sessionfix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave5-K 2026-12-20 adversarial hardening. Fake values only.

// Shapes reach Detail() verbatim today: a hand-built entry must
// not leak or inject log lines through them.
func TestWave5KDetailShapesScrubbed(t *testing.T) {
	e := Entry{
		Method: "GET", Template: "/account", Verdict: VerdictIDInURL,
		Loud: true, Hits: 1, Identities: []string{"alice"},
		Statuses: []int{200},
		Shapes:   []string{"sid", "sk-live-fakefakefake\nFAKE-LOG"},
	}
	d := e.Detail()
	for _, leak := range []string{"sk-live", "\n", "FAKE-LOG"} {
		if strings.Contains(d, leak) {
			t.Fatalf("detail leaked %q: %q", leak, d)
		}
	}
	if !strings.Contains(d, "sid") {
		t.Fatalf("legitimate shape dropped: %q", d)
	}
}

// Encoded matrix names, PHP-style space/dot name folding, the
// classic-ASP prefixed name and a bare session parameter are
// session IDs in the URL; values never print.
func TestWave5KSessionParamSpellings(t *testing.T) {
	for _, rawURL := range []string{
		"https://api.example.test/a;%73id=fakevalue",
		"https://api.example.test/a?session+id=fakevalue",
		"https://api.example.test/a?%20sid=fakevalue",
		"https://api.example.test/a?ASPSESSIONIDQQQQ=fakevalue",
		"https://api.example.test/a?session=fakevalue",
		"https://api.example.test/a;session=fakevalue",
	} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200, URL: rawURL}})
		if e, ok := verdicts(entries)[VerdictIDInURL]; !ok || !e.Loud {
			t.Fatalf("url %s missed: %+v", rawURL, entries)
		}
		if strings.Contains(h19All(entries), "fakevalue") {
			t.Fatalf("value leaked for %s", rawURL)
		}
	}
	for _, rawURL := range []string{
		"https://api.example.test/a?session_count=3",
		"https://api.example.test/a?sessions=fakevalue",
	} {
		if entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200, URL: rawURL}}); len(entries) != 0 {
			t.Fatalf("lookalike %s flagged: %+v", rawURL, entries)
		}
	}
}

// Host pairing and cookie evidence survive spelling variants:
// repeated trailing root dots, padded/fullwidth Set-Cookie name.
func TestWave5KHostAndCookieHeaderSpellings(t *testing.T) {
	padded := []models.HeaderRecord{{
		Name: " Ｓet-Cookie ", Present: true,
		Cookies: []models.CookieFlags{{SessionLike: true}},
	}}
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "anonymous", Method: "GET", Status: 200,
			URL: "https://api.example.test../login", ResponseHeaders: padded},
		{IdentityLabel: "alice", Method: "POST", Status: 302,
			URL: "https://api.example.test/login", ResponseHeaders: noHeaders()},
	})
	if e, ok := verdicts(entries)[VerdictNoRotation]; !ok || !e.Loud {
		t.Fatalf("trailing-dot host / padded set-cookie missed: %+v", entries)
	}
}

// Browsers resolve backslashes as path separators in special
// URLs: a backslash login route and backslash authority are the
// same route/host as their slash spelling.
func TestWave5KBackslashURLSpellings(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "anonymous", Method: "GET", Status: 200,
			URL: `https://api.example.test\login`, ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "POST", Status: 302,
			URL: `https://api.example.test\login`, ResponseHeaders: noHeaders()},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: `https://api.example.test\account?sid=fakevalue`},
	})
	by := verdicts(entries)
	if e, ok := by[VerdictNoRotation]; !ok || !e.Loud || e.Template != "/login" {
		t.Fatalf("backslash login missed: %+v", entries)
	}
	if e, ok := by[VerdictIDInURL]; !ok || e.Template != "/account" {
		t.Fatalf("backslash account template wrong: %+v", entries)
	}
	if strings.Contains(h19All(entries), "fakevalue") {
		t.Fatal("value leaked")
	}
}

// A login/logout exchange with no recorded status cannot be
// judged served: it is unjudgeable, never silently dropped.
func TestWave5KStatusZeroUnjudgeable(t *testing.T) {
	for _, ex := range []models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 0,
			URL: "https://api.example.test/login", ResponseHeaders: noHeaders()},
		{IdentityLabel: "alice", Method: "GET", Status: 0,
			URL: "https://api.example.test/logout", ResponseHeaders: noHeaders()},
	} {
		entries := Analyze([]models.Exchange{ex})
		if e, ok := verdicts(entries)[VerdictUnjudgeable]; !ok || e.Loud {
			t.Fatalf("%s %s status 0: %+v", ex.Method, ex.URL, entries)
		}
	}
	// A refused login stays unjudged, not unjudgeable.
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 401,
			URL: "https://api.example.test/login", ResponseHeaders: noHeaders()},
	})
	if len(entries) != 0 {
		t.Fatalf("refused login judged: %+v", entries)
	}
}
