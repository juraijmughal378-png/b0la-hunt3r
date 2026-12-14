package iframesandbox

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

const covBody = `<iframe src="https://widget.example.test/"></iframe>`

func TestCoverageStatusAndEmpty(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %#v", entries)
	}
	var exchanges []models.Exchange
	for _, status := range []int{0, 199, 300, 404} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"https://app.example.test/home", covBody))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, "https://app.example.test/home", covBody),
		covExchange("alice", "GET", 201, "https://app.example.test/home", covBody),
	})
	e := verdicts(entries)[VerdictCrossOriginUnsandboxed]
	if e.Hits != 2 || !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{201, 299}) {
		t.Fatalf("entries = %+v", entries)
	}
	cases := map[string]models.Exchange{
		"empty":      page("https://app.example.test/home", ""),
		"no iframe":  page("https://app.example.test/home", `<p>hi</p>`),
		"relative":   page("/home", covBody),
		"bad url":    page("https://exa mple.test/home", covBody),
		"no src":     page("https://app.example.test/home", `<iframe></iframe>`),
		"empty src":  page("https://app.example.test/home", `<iframe src=""></iframe>`),
		"about":      page("https://app.example.test/home", `<iframe src="about:blank"></iframe>`),
		"javascript": page("https://app.example.test/home", `<iframe src="javascript:void(0)"></iframe>`),
		"bad src":    page("https://app.example.test/home", "<iframe src=\"https://exa mple.test/\"></iframe>"),
	}
	for name, ex := range cases {
		if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}

func TestCoverageSandboxVariants(t *testing.T) {
	body := `<IFRAME SRC='https://widget.example.test/' SANDBOX='ALLOW-SCRIPTS'></IFRAME>` +
		`<iframe src=https://widget.example.test/ sandbox=allow-forms></iframe>` +
		`<iframe src="https://widget.example.test/" sandbox="allow-popups allow-forms"></iframe>` +
		`<iframe src="//widget.example.test/"></iframe>` +
		`<iframe src="https://app.example.test:443/frame" sandbox="custom-token"></iframe>`
	by := verdicts(Analyze([]models.Exchange{
		page("https://app.example.test/home", body)}))
	if e := by[VerdictSandboxed]; e.Hits != 4 {
		t.Fatalf("entries = %+v", by)
	}
	if e := by[VerdictCrossOriginUnsandboxed]; !e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", by)
	}
	// Unknown sandbox tokens are counted, not echoed.
	for _, s := range by[VerdictSandboxed].Shapes {
		if strings.Contains(s, "custom-token") {
			t.Fatalf("shape echoes unknown token: %v", by[VerdictSandboxed].Shapes)
		}
	}
}

func TestCoverageSandboxClassDirect(t *testing.T) {
	if sandboxClassOf(nil, false) != "no-sandbox" ||
		sandboxClassOf(map[string]bool{}, true) != "sandbox:empty" ||
		sandboxClassOf(map[string]bool{"allow-forms": true}, true) != "sandbox:allow-forms" ||
		sandboxClassOf(map[string]bool{"weird": true}, true) != "sandbox:other-tokens" {
		t.Fatalf("sandboxClassOf mismatch")
	}
	tokens, ok := sandboxTokens(`<iframe sandbox>`)
	if !ok || len(tokens) != 0 {
		t.Fatalf("bare sandbox = %v %v", tokens, ok)
	}
	if _, ok := sandboxTokens(`<iframe src="/x">`); ok {
		t.Fatalf("absent sandbox reported present")
	}
}

func TestCoverageOversizeSortTemplate(t *testing.T) {
	late := strings.Repeat("x", maxBodyScan) + covBody
	if entries := Analyze([]models.Exchange{
		page("https://app.example.test/home", late)}); len(entries) != 0 {
		t.Fatalf("late = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/zeta", `<iframe srcdoc="x"></iframe>`),
		page("https://app.example.test/alpha", covBody),
		covExchange("alice", "POST", 200, "https://app.example.test/alpha", covBody),
	})
	if len(entries) != 3 || !entries[0].Loud ||
		entries[0].Method != "GET" || entries[1].Method != "POST" {
		t.Fatalf("entries = %+v", entries)
	}
	if templateOf("https://app.example.test") != "/" ||
		templateOf("://bad") != "/" ||
		!isIDShaped("550e8400-e29b-41d4-a716-446655440000") ||
		isIDShaped("home") || isAllDigits("") {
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
