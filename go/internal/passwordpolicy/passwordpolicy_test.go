package passwordpolicy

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

func TestNoMinlengthLoudSignup(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/signup",
			`<form method="post" action="/signup"><input type="password" name="p"></form>`),
	})
	by := verdicts(entries)
	e, ok := by[VerdictNoMinlength]
	if !ok || !e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if e2, ok := by[VerdictNoNewPasswordAutocomplete]; !ok || e2.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestWeakMinlengthLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/register",
			`<form method="post" action="/register"><input type="password" name="p" minlength="6" autocomplete="new-password"></form>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictWeakMinlength || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if len(entries[0].Shapes) != 1 || entries[0].Shapes[0] != "signup:minlength=6" {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
}

func TestStrongShapeQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/create-account",
			`<form method="post" action="/create-account"><input type="password" name="p" minlength="12" autocomplete="new-password"></form>`),
		page("https://app.example.test/account/change-password",
			`<form method="post" action="/account/change-password">`+
				`<input type="password" name="old" autocomplete="current-password">`+
				`<input type="password" name="new" pattern=".{12,}" autocomplete="new-password"></form>`),
	})
	hits := 0
	for _, e := range entries {
		if e.Verdict != VerdictStrongShape || e.Loud {
			t.Fatalf("entries = %+v", entries)
		}
		hits += e.Hits
		if strings.Contains(e.Detail(), ".{12,}") {
			t.Fatalf("detail leaks pattern value: %s", e.Detail())
		}
	}
	if hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestPlainLoginIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<form method="post" action="/login"><input type="password" name="p" autocomplete="current-password"></form>`),
		page("https://app.example.test/login",
			`<form method="post" action="/login"><input type="password" name="p"></form>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestResetAndSetPasswordByTextAndAutocomplete(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/account",
			`<form method="post" action="/account/set"><label>Set password</label><input type="password" name="p" minlength="8"></form>`),
		page("https://app.example.test/reset/confirm",
			`<form method="post" action="/reset/confirm"><input type="password" name="p" minlength="8" autocomplete="new-password"></form>`),
		page("https://app.example.test/welcome",
			`<form method="post" action="/welcome"><input type="password" name="p" minlength="14" autocomplete="new-password"></form>`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictNoNewPasswordAutocomplete]; !ok || e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictStrongShape]; !ok || e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if _, ok := by[VerdictNoMinlength]; ok {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/signup",
			`<form method="post" action="/signup"><input type="password" name="p"></form>`),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/signup",
			ResponseBody: `<form method="post" action="/signup"><input type="password" name="p"></form>`},
	})
	by := verdicts(entries)
	if e := by[VerdictNoMinlength]; e.Hits != 2 || len(e.Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictNoMinlength, VerdictWeakMinlength,
		VerdictNoNewPasswordAutocomplete, VerdictStrongShape,
	} {
		e := Entry{Template: "/signup", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"signup:no-minlength"}}
		if d := e.Detail(); !strings.Contains(d, "/signup") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/signup"); got != "/users/{id}/signup" {
		t.Fatalf("templateOf = %q", got)
	}
}
