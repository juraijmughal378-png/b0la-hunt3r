package loginform

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func page(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: url, ResponseBody: body}
}

func TestPasswordOverHTTPLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("http://app.example.test/login",
			`<form method="post" action="/login"><input type="password" name="p" autocomplete="current-password"></form>`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictPasswordOverHTTP]; !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestPasswordViaGETLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<form action="/login"><input type="password" name="p" autocomplete="off"></form>`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictPasswordViaGET]; !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestActionDowngradeLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<form method="post" action="http://app.example.test/login"><input type="password" autocomplete="current-password"></form>`),
	})
	by := verdicts(entries)
	if _, ok := by[VerdictActionDowngrade]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
	if _, ok := by[VerdictPasswordOverHTTP]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCleanPasswordFormQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<form method="post" action="/login"><input type="text" name="u"><input type="password" autocomplete="current-password"></form>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictPasswordForm || entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAutocompleteOnQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<form method="post" action="/login"><input type="password" name="p"></form>`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictAutocompleteOn]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNonPasswordFormDowngradeOnly(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/search",
			`<form method="get" action="http://app.example.test/search"><input type="text" name="q"></form>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictActionDowngrade {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailAndTemplate(t *testing.T) {
	for _, verdict := range []string{
		VerdictPasswordOverHTTP, VerdictPasswordViaGET,
		VerdictActionDowngrade, VerdictAutocompleteOn, VerdictPasswordForm,
	} {
		e := Entry{Template: "/login", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Hosts: []string{"app.example.test"}}
		if d := e.Detail(); !strings.Contains(d, "/login") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/login"); got != "/users/{id}/login" {
		t.Fatalf("templateOf = %q", got)
	}
	if got := templateOf("://bad"); got != "/" {
		t.Fatalf("templateOf bad = %q", got)
	}
}

// Panel review 2026-12-12 (Gemini): a password form
// posting cross-origin is a credential-harvesting shape.
func TestCrossOriginActionLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<form method="post" action="https://collect.example.net/login"><input type="password" autocomplete="current-password"></form>`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictCrossOriginAction]; !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}
