package sri

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening (2026-12-12 extra): every Detail
// sentence, template collapsing and sort tiebreaks
// pinned directly.

func TestDetailEveryVerdict(t *testing.T) {
	for _, verdict := range []string{
		VerdictScriptNoIntegrity, VerdictStyleNoIntegrity,
		VerdictMixedActive, VerdictMixedPassive, VerdictIntegrityObserved,
	} {
		e := Entry{Template: "/dashboard", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Hosts: []string{"cdn.example.net"}}
		if d := e.Detail(); !strings.Contains(d, "/dashboard") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
}

func TestTemplateCollapsing(t *testing.T) {
	cases := map[string]string{
		"https://app.example.test/users/42":                                   "/users/{id}",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000": "/users/{id}",
		"https://app.example.test/page;jsessionid=ABC":                        "/page",
		"https://app.example.test/":                                           "/",
		"://bad":                                                              "/",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestSortTiebreaks(t *testing.T) {
	mk := func(method, path, body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: method, Status: 200,
			URL: "https://app.example.test" + path, ResponseBody: body}
	}
	script := `<script src="https://cdn.example.net/x.js"></script>`
	style := `<link rel="stylesheet" href="https://cdn.example.net/a.css">`
	entries := Analyze([]models.Exchange{
		mk("POST", "/b", script),
		mk("GET", "/b", script),
		mk("GET", "/a", script),
		mk("GET", "/a", style),
	})
	if len(entries) != 4 {
		t.Fatalf("entries = %+v", entries)
	}
	if !entries[0].Loud || entries[3].Loud {
		t.Fatalf("sort = %+v", entries)
	}
	if entries[0].Template != "/a" || entries[0].Method != "GET" {
		t.Fatalf("first = %+v", entries[0])
	}
}
