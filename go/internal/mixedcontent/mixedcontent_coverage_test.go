package mixedcontent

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

const covBody = `<script src="http://cdn.example.test/a.js"></script>`

func TestCoverageStatusAndEmpty(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %#v", entries)
	}
	var exchanges []models.Exchange
	for _, status := range []int{0, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"https://app.example.test/home", covBody))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, "https://app.example.test/home", covBody),
		covExchange("alice", "GET", 201, "https://app.example.test/home", covBody),
	})
	e := verdicts(entries)[VerdictActiveHTTP]
	if e.Hits != 2 || !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{201, 299}) {
		t.Fatalf("entries = %+v", entries)
	}
	cases := map[string]models.Exchange{
		"empty":        page("https://app.example.test/home", ""),
		"no tags":      page("https://app.example.test/home", "plain text"),
		"relative":     page("/home", covBody),
		"bad url":      page("https://exa mple.test/home", covBody),
		"no src":       page("https://app.example.test/home", `<script>var x=1</script>`),
		"empty src":    page("https://app.example.test/home", `<img src="">`),
		"fragment":     page("https://app.example.test/home", `<img src="#x">`),
		"data uri":     page("https://app.example.test/home", `<img src="data:image/png;base64,AAAA">`),
		"blob":         page("https://app.example.test/home", `<iframe src="blob:https://app.example.test/1"></iframe>`),
		"javascript":   page("https://app.example.test/home", `<iframe src="javascript:alert(1)"></iframe>`),
		"relative img": page("https://app.example.test/home", `<img src="a.png">`),
		"bad ref":      page("https://app.example.test/home", "<img src=\"http://exa mple.test/a.png\">"),
		"input text":   page("https://app.example.test/home", `<input type="text" src="http://x.example.test/a">`),
		"link no href": page("https://app.example.test/home", `<link rel="stylesheet">`),
	}
	for name, ex := range cases {
		if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}

func TestCoverageTagKinds(t *testing.T) {
	body := `<object data="http://x.example.test/a.swf"></object>` +
		`<embed src="http://x.example.test/b.swf">` +
		`<input type="image" src="http://x.example.test/c.png">` +
		`<audio src="http://x.example.test/d.mp3"></audio>` +
		`<source src="http://x.example.test/e.mp4">` +
		`<track src="http://x.example.test/f.vtt">` +
		`<link rel="icon" href="http://x.example.test/favicon.ico">` +
		`<link rel="preload" href="http://x.example.test/g.js">`
	by := verdicts(Analyze([]models.Exchange{
		page("https://app.example.test/home", body)}))
	if e := by[VerdictActiveHTTP]; e.Hits != 3 {
		t.Fatalf("active = %+v", e)
	}
	if e := by[VerdictPassiveHTTP]; e.Hits != 5 {
		t.Fatalf("passive = %+v", e)
	}
}

func TestCoverageCaseQuotesAndSameOrigin(t *testing.T) {
	body := `<SCRIPT SRC='HTTP://APP.EXAMPLE.TEST/a.js'></SCRIPT>` +
		`<img src=http://app.example.test/b.png>` +
		`<script src="https://app.example.test:443/c.js"></script>`
	by := verdicts(Analyze([]models.Exchange{
		page("https://app.example.test/home", body)}))
	if e := by[VerdictActiveHTTP]; e.Hits != 1 ||
		len(e.Shapes) != 1 || e.Shapes[0] != "script:http:cross-origin" {
		// http vs https scheme differs: cross-origin.
		t.Fatalf("active = %+v", e)
	}
	if e := by[VerdictHTTPSSubresource]; e.Hits != 1 ||
		e.Shapes[0] != "script:https:same-origin" {
		t.Fatalf("https = %+v", e)
	}
}

func TestCoverageOversizeSortAndTemplate(t *testing.T) {
	late := strings.Repeat("x", maxBodyScan) + covBody
	if entries := Analyze([]models.Exchange{
		page("https://app.example.test/home", late)}); len(entries) != 0 {
		t.Fatalf("late entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/zeta", `<img src="https://x.example.test/a.png">`),
		page("https://app.example.test/alpha", covBody),
		covExchange("alice", "POST", 200, "https://app.example.test/alpha", covBody),
	})
	if len(entries) != 3 || !entries[0].Loud ||
		entries[0].Method != "GET" || entries[1].Method != "POST" {
		t.Fatalf("entries = %+v", entries)
	}
	if got := templateOf("https://app.example.test"); got != "/" {
		t.Fatalf("templateOf = %q", got)
	}
	if got := templateOf("://bad"); got != "/" {
		t.Fatalf("templateOf = %q", got)
	}
	if !isIDShaped("550e8400-e29b-41d4-a716-446655440000") ||
		!isIDShaped("507f1f77bcf86cd799439011") ||
		isIDShaped("home") || isAllDigits("") {
		t.Fatalf("id shape mismatch")
	}
	if d := (Entry{}).Detail(); strings.Contains(d, "good shape") ||
		!strings.Contains(d, "no claim made") {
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
