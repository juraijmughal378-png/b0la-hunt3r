package sessionfix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening (2026-12-12 extra): every Detail
// sentence, template collapsing, host parsing and
// login/logout segment spellings pinned directly.

func TestDetailEveryVerdict(t *testing.T) {
	for _, verdict := range []string{
		VerdictNoRotation, VerdictIDInURL, VerdictLogoutNoClr,
		VerdictRotation, VerdictTokenLogin, VerdictLogoutClear,
		VerdictUnjudgeable,
	} {
		e := Entry{
			Template: "/login", Method: "POST", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"sid"},
		}
		if d := e.Detail(); !strings.Contains(d, "/login") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
}

func TestTemplateCollapsingAndHost(t *testing.T) {
	cases := map[string]string{
		"https://api.example.test/users/42":                                   "/users/{id}",
		"https://api.example.test/users/550e8400-e29b-41d4-a716-446655440000": "/users/{id}",
		"https://api.example.test/users/507f1f77bcf86cd799439011":             "/users/{id}",
		"https://api.example.test/account;jsessionid=ABC":                     "/account",
		"https://api.example.test/":                                           "/",
		"://bad":                                                              "/",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
	if got := hostOf("https://API.Example.Test:8443/login"); got != "api.example.test:8443" {
		t.Fatalf("hostOf = %q", got)
	}
	if got := hostOf("://bad"); got != "" {
		t.Fatalf("hostOf bad = %q", got)
	}
}

func TestLoginSegmentSpellings(t *testing.T) {
	for _, path := range []string{"/sign-in", "/auth/authenticate", "/v1/login"} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", Status: 200,
				URL: "https://api.example.test" + path, ResponseHeaders: sessionCookie()},
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictRotation {
			t.Fatalf("%s: entries = %+v", path, entries)
		}
	}
	// A segment merely containing the token is not a login.
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/logins-report", ResponseHeaders: sessionCookie()},
	})
	if len(entries) != 0 {
		t.Fatalf("logins-report judged as login: %+v", entries)
	}
}

func TestSortTiebreaks(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/b/logout", ResponseHeaders: noHeaders()},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/b?sid=1"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/a?sid=1"},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/a/login", ResponseHeaders: sessionCookie()},
	})
	if len(entries) != 4 {
		t.Fatalf("entries = %+v", entries)
	}
	if !entries[0].Loud || entries[3].Loud {
		t.Fatalf("sort = %+v", entries)
	}
}
