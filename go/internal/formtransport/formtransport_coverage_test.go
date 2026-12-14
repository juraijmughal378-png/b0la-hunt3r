package formtransport

import (
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func covExchange(identity, method string, status int, rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method,
		Status: status, URL: rawURL, ResponseBody: body}
}

const covBody = `<form method="post" action="/login"><input type="password"></form>`

func TestCoverageStatusAndEmpty(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %#v", entries)
	}
	var exchanges []models.Exchange
	for _, status := range []int{0, 199, 300, 404} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"https://app.example.test/login", covBody))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, "https://app.example.test/login", covBody),
		covExchange("alice", "GET", 201, "https://app.example.test/login", covBody),
	})
	e := verdicts(entries)[VerdictHTTPSPost]
	if e.Hits != 2 || !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{201, 299}) {
		t.Fatalf("entries = %+v", entries)
	}
	cases := map[string]models.Exchange{
		"empty":        page("https://app.example.test/login", ""),
		"no form":      page("https://app.example.test/login", `<p>hi</p>`),
		"unclosed":     page("https://app.example.test/login", `<form action="/x"><input type="password">`),
		"relative url": page("/login", covBody),
		"bad url":      page("https://exa mple.test/login", covBody),
		"dialog":       page("https://app.example.test/login", `<form method="dialog"><input type="password"></form>`),
		"mailto":       page("https://app.example.test/login", `<form method="post" action="mailto:a@example.test"><input type="password"></form>`),
		"javascript":   page("https://app.example.test/login", `<form action="javascript:void(0)"><input type="password"></form>`),
		"bad action":   page("https://app.example.test/login", "<form method=\"post\" action=\"http://exa mple.test/x\"><input type=\"password\"></form>"),
	}
	for name, ex := range cases {
		if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}

func TestCoverageFieldClasses(t *testing.T) {
	cases := map[string]string{
		`<input type="password">`:                      "password",
		`<input autocomplete="cc-csc">`:                "payment",
		`<input name="iban">`:                          "payment",
		`<input id="user_ssn">`:                        "payment",
		`<input autocomplete="one-time-code">`:         "otp",
		`<input name="totp_code">`:                     "otp",
		`<input name="api_key">`:                       "secret",
		`<input name="auth_token">`:                    "secret",
		`<input type="email" name="email">`:            "plain",
		`<textarea name="comment"></textarea>`:         "plain",
		`<input name="q"><input type="password">`:      "password",
		`<input name="otp"><input name="card_number">`: "payment",
	}
	for inner, want := range cases {
		if got := fieldClass(inner); got != want {
			t.Fatalf("fieldClass(%q) = %q, want %q", inner, got, want)
		}
	}
	// Secret-class form over http is loud, name not recorded.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/keys",
			`<form method="post" action="http://app.example.test/keys">`+
				`<input name="api_key_secret_value"></form>`),
	})
	e := verdicts(entries)[VerdictSensitiveOverHTTP]
	if !e.Loud || strings.Contains(e.Detail(), "api_key_secret_value") {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageMethodAndActionVariants(t *testing.T) {
	// Invalid method defaults to GET; protocol-relative
	// cross-origin; missing action posts to the page.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<form method="banana" action="/login"><input type="password"></form>`),
		page("https://app.example.test/checkout",
			`<form method="POST" action="//pay.example.test/charge"><input type="password"></form>`),
		page("https://app.example.test/login",
			`<form method="post"><input type="password"></form>`),
	})
	by := verdicts(entries)
	if e := by[VerdictSensitiveViaGET]; !e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictCrossOriginSensitive]; !e.Loud || e.Hits != 1 ||
		e.Shapes[0] != "post:https:cross-origin:password" {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictHTTPSPost]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageOversizeSortTemplate(t *testing.T) {
	late := strings.Repeat("x", maxBodyScan) + covBody
	if entries := Analyze([]models.Exchange{
		page("https://app.example.test/login", late)}); len(entries) != 0 {
		t.Fatalf("late = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/zeta", covBody),
		page("https://app.example.test/alpha",
			`<form action="http://app.example.test/alpha"><input type="password"></form>`),
		covExchange("alice", "POST", 200, "https://app.example.test/alpha",
			`<form action="http://app.example.test/alpha"><input type="password"></form>`),
	})
	if len(entries) == 0 || !entries[0].Loud || entries[0].Method != "GET" {
		t.Fatalf("entries = %+v", entries)
	}
	if templateOf("https://app.example.test") != "/" ||
		templateOf("://bad") != "/" ||
		!isIDShaped("42") || isIDShaped("login") || isAllDigits("") {
		t.Fatalf("template/id mismatch")
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "good shape") {
		t.Fatalf("zero detail = %q", d)
	}
}

func TestCoverageHelpersDirect(t *testing.T) {
	cases := map[string]string{
		"https://app.example.test/users/42/home":                                   "/users/{id}/home",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/home": "/users/{id}/home",
		"https://app.example.test/users/507f1f77bcf86cd799439011/home":             "/users/{id}/home",
		"https://app.example.test/home;jsessionid=abc":                             "/home",
		"https://app.example.test/;jsessionid=abc/home":                            "/home",
		"https://app.example.test//home//":                                         "/home",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
	if isIDShaped("gggggggggggggggggggggggg") ||
		isIDShaped("550e8400xe29b-41d4-a716-446655440000") ||
		!isAllDigits("007") || isAllDigits("07a") {
		t.Fatalf("isIDShaped mismatch")
	}
	pageURL := mustParse(t, "https://app.example.test/home")
	if originRelation(pageURL, mustParse(t, "/local")) != "same-origin" ||
		originRelation(pageURL, mustParse(t, "https://app.example.test:443/x")) != "same-origin" ||
		originRelation(pageURL, mustParse(t, "https://other.example.test/x")) != "cross-origin" ||
		originRelation(pageURL, mustParse(t, "http://app.example.test/x")) != "cross-origin" {
		t.Fatalf("originRelation mismatch")
	}
	if effectivePort(mustParse(t, "https://h.example.test")) != "443" ||
		effectivePort(mustParse(t, "http://h.example.test")) != "80" ||
		effectivePort(mustParse(t, "ftp://h.example.test")) != "" ||
		effectivePort(mustParse(t, "https://h.example.test:8443")) != "8443" {
		t.Fatalf("effectivePort mismatch")
	}
	if v, ok := attrValue(`<x src="a">`, "src"); !ok || v != "a" {
		t.Fatalf("attrValue quoted = %q %v", v, ok)
	}
	if v, ok := attrValue(`<x src='b'>`, "src"); !ok || v != "b" {
		t.Fatalf("attrValue single = %q %v", v, ok)
	}
	if v, ok := attrValue(`<x src=c>`, "src"); !ok || v != "c" {
		t.Fatalf("attrValue unquoted = %q %v", v, ok)
	}
	if v, ok := attrValue(`<x src="">`, "src"); !ok || v != "" {
		t.Fatalf("attrValue empty = %q %v", v, ok)
	}
	if _, ok := attrValue(`<x data-src="a">`, "src"); ok {
		t.Fatalf("attrValue matched data-src")
	}
	if _, ok := attrValue(`<x>`, "src"); ok {
		t.Fatalf("attrValue matched absent")
	}
}

func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u
}
