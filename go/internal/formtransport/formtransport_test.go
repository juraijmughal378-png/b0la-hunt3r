package formtransport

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

func TestSensitiveOverHTTPLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<form method="post" action="http://app.example.test/login?next=SECRET">`+
				`<input type="password" name="p"></form>`),
	})
	e := verdicts(entries)[VerdictSensitiveOverHTTP]
	if !e.Loud || e.Hits != 1 || len(e.Shapes) != 1 ||
		e.Shapes[0] != "post:http:cross-origin:password" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(e.Detail(), "SECRET") {
		t.Fatalf("detail leaks query: %s", e.Detail())
	}
}

func TestSensitiveViaGETLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/pay",
			`<form action="/pay"><input name="card_number" autocomplete="cc-number"></form>`),
		page("https://app.example.test/verify",
			`<form method="get" action="/verify"><input name="otp" autocomplete="one-time-code"></form>`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if e.Verdict != VerdictSensitiveViaGET || !e.Loud || e.Hits != 1 {
			t.Fatalf("entries = %+v", entries)
		}
	}
}

func TestCrossOriginForms(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/checkout",
			`<form method="post" action="https://pay.example.test/charge">`+
				`<input type="password" name="p"></form>`+
				`<form method="post" action="https://news.example.test/subscribe">`+
				`<input type="email" name="e"></form>`),
	})
	by := verdicts(entries)
	if e := by[VerdictCrossOriginSensitive]; !e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictCrossOrigin]; e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHTTPSPostGoodAndHTTPPlain(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<form method="post" action="/login"><input type="password" name="p"></form>`),
		page("http://app.example.test/search",
			`<form method="post" action="/search"><input type="text" name="q"></form>`),
		page("https://app.example.test/search",
			`<form method="get" action="/search"><input type="text" name="q"></form>`),
	})
	by := verdicts(entries)
	if e := by[VerdictHTTPSPost]; e.Loud || e.Hits != 1 ||
		e.Shapes[0] != "post:https:same-origin:password" {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictHTTPForm]; e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if len(entries) != 2 {
		t.Fatalf("plain https GET must be ignored: %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	body := `<form method="post" action="/login"><input type="password"></form>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/users/42/login", body),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://app.example.test/users/43/login", ResponseBody: body},
	})
	e := verdicts(entries)[VerdictHTTPSPost]
	if e.Hits != 2 || len(e.Identities) != 2 ||
		e.Template != "/users/{id}/login" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{VerdictSensitiveOverHTTP,
		VerdictSensitiveViaGET, VerdictCrossOriginSensitive,
		VerdictCrossOrigin, VerdictHTTPForm, VerdictHTTPSPost} {
		en := Entry{Template: "/login", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"post:https:same-origin:password"}}
		if d := en.Detail(); !strings.Contains(d, "/login") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
}
