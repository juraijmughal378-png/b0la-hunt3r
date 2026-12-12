package loginform

import (
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening (2026-12-12 extra): resolve,
// isIDShaped, sort tiebreaks and Analyze edges pinned.

func TestResolveEdges(t *testing.T) {
	page, _ := url.Parse("https://app.example.test/login")
	if got := resolve(page, ""); got != page {
		t.Fatalf("empty action = %v", got)
	}
	if got := resolve(page, "http://app.example.test/login"); got == nil || got.Scheme != "http" {
		t.Fatalf("absolute action = %v", got)
	}
	if got := resolve(page, "://bad url"); got != nil {
		t.Fatalf("bad action = %v", got)
	}
}

func TestIsIDShaped(t *testing.T) {
	cases := map[string]bool{
		"42":                                   true,
		"550e8400-e29b-41d4-a716-446655440000": true,
		"507f1f77bcf86cd799439011":             true,
		"507f1f77bcf86cd79943901g":             false,
		"login":                                false,
		"":                                     false,
	}
	for seg, want := range cases {
		if got := isIDShaped(seg); got != want {
			t.Fatalf("isIDShaped(%q) = %v, want %v", seg, got, want)
		}
	}
}

func TestSortTiebreaksAndEdges(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/b/login",
			`<form><input type="password" autocomplete="off"></form>`),
		page("https://app.example.test/a/login",
			`<form><input type="password" autocomplete="off"></form>`),
		// No form: skipped.
		page("https://app.example.test/home", `<html>hello</html>`),
		// Error page: skipped.
		{IdentityLabel: "alice", Method: "GET", Status: 500,
			URL:          "https://app.example.test/login",
			ResponseBody: `<form><input type="password"></form>`},
		// Bad page URL: skipped.
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "://bad",
			ResponseBody: `<form><input type="password"></form>`},
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Template != "/a/login" || entries[1].Template != "/b/login" {
		t.Fatalf("sort = %+v", entries)
	}
}

// Round 2: body truncation, method tiebreak and
// matrix-parameter template segments.
func TestAnalyzeRound2Edges(t *testing.T) {
	big := page("https://app.example.test/login",
		strings.Repeat("x", maxBodyScan+10)+
			`<form><input type="password"></form>`)
	if entries := Analyze([]models.Exchange{big}); len(entries) != 0 {
		t.Fatalf("form beyond scan bound judged: %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:          "https://app.example.test/login;jsessionid=ABC",
			ResponseBody: `<form><input type="password" autocomplete="off"></form>`},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/login",
			ResponseBody: `<form><input type="password" autocomplete="off"></form>`},
	})
	if len(entries) != 2 || entries[0].Method != "GET" {
		t.Fatalf("entries = %+v", entries)
	}
	if got := templateOf("https://app.example.test/;jsessionid=ABC"); got != "/" {
		t.Fatalf("templateOf matrix-only = %q", got)
	}
}

// Detail sentences for every verdict, including the
// cross-origin action added in panel round 3.
func TestDetailAllVerdicts(t *testing.T) {
	for _, verdict := range []string{
		VerdictPasswordOverHTTP, VerdictPasswordViaGET,
		VerdictActionDowngrade, VerdictCrossOriginAction,
		VerdictAutocompleteOn, VerdictPasswordForm,
	} {
		e := Entry{Template: "/login", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Hosts: []string{"evil.example.net"}}
		if d := e.Detail(); d == "" {
			t.Fatalf("%s detail empty", verdict)
		}
	}
}
