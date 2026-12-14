package styleguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func covExchange(identity, method string, status int, rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method,
		Status: status, URL: rawURL, ResponseBody: body}
}

const covStyle = `<style>@import "http://cdn.other.test/x.css";</style>`

func TestCoverageStatusFilterBoundaries(t *testing.T) {
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"https://app.example.test/home", covStyle))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, "https://app.example.test/home", covStyle),
		covExchange("alice", "GET", 201, "https://app.example.test/home", covStyle),
		covExchange("alice", "GET", 201, "https://app.example.test/home", covStyle),
	})
	e := verdicts(entries)[VerdictHTTPImport]
	if e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) {
		t.Fatalf("identities = %v", e.Identities)
	}
	if !reflect.DeepEqual(e.Statuses, []int{201, 299}) {
		t.Fatalf("statuses = %v", e.Statuses)
	}
}

func TestCoverageEmptyAndMalformedInputs(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %#v", entries)
	}
	cases := map[string][]models.Exchange{
		"empty body":   {page("https://app.example.test/home", "")},
		"no css":       {page("https://app.example.test/home", `<p>hi</p>`)},
		"plain css":    {page("https://app.example.test/home", `<style>body{color:red}</style>`)},
		"data import":  {page("https://app.example.test/home", `<style>@import "data:text/css,body{}";</style>`)},
		"relative URL": {page("/home", covStyle)},
		"hostless URL": {page("home", covStyle)},
		"bad URL":      {page("https://exa mple.test/home", covStyle)},
		"control URL":  {page("https://app.example.test/ho\x7fme", covStyle)},
	}
	for name, exchanges := range cases {
		if entries := Analyze(exchanges); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}

func TestCoverageOversizeBodyTruncation(t *testing.T) {
	late := strings.Repeat("x", maxBodyScan) + covStyle
	if entries := Analyze([]models.Exchange{
		page("https://app.example.test/home", late),
	}); len(entries) != 0 {
		t.Fatalf("late style entries = %+v", entries)
	}
	body := covStyle + strings.Repeat("x", maxBodyScan) + covStyle
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home", body),
	})
	if e := verdicts(entries)[VerdictHTTPImport]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageServedCSSByContentType(t *testing.T) {
	ex := page("https://app.example.test/assets/theme",
		`@import "https://fonts.other.test/f.css";`)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Type", Present: true, Value: "text/css; charset=utf-8"},
	}
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 ||
		entries[0].Verdict != VerdictCrossOriginImport ||
		entries[0].Shapes[0] != "served-css:import:cross-origin" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageLoopbackAndHTTPPage(t *testing.T) {
	// Loopback http import is the ordinary local-dev shape.
	entries := Analyze([]models.Exchange{
		page("http://localhost:8080/home",
			`<style>@import "/base.css";</style>`),
	})
	if len(entries) != 1 ||
		entries[0].Verdict != VerdictSameOriginImport || entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// url(http) on an http page is not mixed content.
	entries = Analyze([]models.Exchange{
		page("http://app.example.test/home",
			`<style>.a{background:url(http://img.other.test/a.png)}</style>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	if isLoopback("example.test") || isLoopback("") ||
		!isLoopback("LOCALHOST") {
		t.Fatalf("isLoopback edge mismatch")
	}
}

func TestCoverageImportNotDoubleCountedAsURL(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<style>@import url(http://cdn.other.test/x.css);</style>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPImport {
		t.Fatalf("entries = %+v", entries)
	}
	if !insideSpans(5, [][2]int{{0, 10}}) ||
		insideSpans(10, [][2]int{{0, 10}}) ||
		insideSpans(5, nil) {
		t.Fatalf("insideSpans edge mismatch")
	}
}

func TestCoverageSortLoudFirstMethod(t *testing.T) {
	entries := Analyze([]models.Exchange{
		covExchange("alice", "POST", 200, "https://app.example.test/home",
			`<style>@import "/base.css";</style>`),
		covExchange("alice", "GET", 200, "https://app.example.test/zeta",
			covStyle),
		covExchange("alice", "GET", 200, "https://app.example.test/home",
			`<style>@import "/base.css";</style>`),
	})
	if len(entries) != 3 || !entries[0].Loud ||
		entries[1].Method != "GET" || entries[2].Method != "POST" {
		t.Fatalf("entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		covExchange("alice", " get ", 200, "https://app.example.test/home",
			`<style>@import "/base.css";</style>`),
		covExchange("bob", "GET", 200, "https://app.example.test/home",
			`<style>@import "/base.css";</style>`),
	})
	if len(entries) != 1 || entries[0].Method != "GET" ||
		entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageTemplateOfEdges(t *testing.T) {
	cases := map[string]string{
		"":                                  "/",
		"https://app.example.test":          "/",
		"://bad-url":                        "/",
		"https://app.example.test/home":     "/home",
		"https://app.example.test/home?x=1": "/home",
		"https://app.example.test//home//":  "/home",
		"https://app.example.test/home;jsessionid=abc":                             "/home",
		"https://app.example.test/;jsessionid=abc/home":                            "/home",
		"https://app.example.test/;jsessionid=abc":                                 "/",
		"https://app.example.test/users/42/home":                                   "/users/{id}/home",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/home": "/users/{id}/home",
		"https://app.example.test/users/507f1f77bcf86cd799439011/home":             "/users/{id}/home",
		"https://app.example.test/users/gggggggggggggggggggggggg/home":             "/users/gggggggggggggggggggggggg/home",
		"https://app.example.test/users/507f1f77bcf86cd79943901/home":              "/users/507f1f77bcf86cd79943901/home",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestCoverageIsIDShapedDirect(t *testing.T) {
	cases := map[string]bool{
		"": false, "0": true, "123456": true, "12a": false,
		"home":                                 false,
		"550e8400-e29b-41d4-a716-446655440000": true,
		"zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz": true,
		"550e8400xe29b-41d4-a716-446655440000": false,
		"507f1f77bcf86cd799439011":             true,
		"507F1F77BCF86CD799439011":             true,
		"507f1f77bcf86cd79943901g":             false,
		"507f1f77bcf86cd79943901":              false,
		"507f1f77bcf86cd7994390111":            false,
	}
	for seg, want := range cases {
		if got := isIDShaped(seg); got != want {
			t.Fatalf("isIDShaped(%q) = %v, want %v", seg, got, want)
		}
	}
	if isAllDigits("") || !isAllDigits("007") || isAllDigits("07a") {
		t.Fatalf("isAllDigits edge mismatch")
	}
}

func TestCoverageDetailVariants(t *testing.T) {
	base := Entry{Template: "/home", Method: "GET",
		Identities: []string{"alice", "bob"}, Hits: 3,
		Statuses: []int{200, 201}, Shapes: []string{"style-block:import:http"}}
	wantSub := map[string]string{
		VerdictHTTPImport:        "imports a stylesheet",
		VerdictDangerousCSS:      "expression() or a javascript: url()",
		VerdictCrossOriginImport: "cross-origin over https",
		VerdictHTTPURLInHTTPS:    "url(http://)",
		VerdictSameOriginImport:  "same-origin stylesheet",
	}
	for verdict, sub := range wantSub {
		e := base
		e.Verdict = verdict
		d := e.Detail()
		for _, frag := range []string{"GET /home", "style-block:import:http",
			"3 hit(s)", "alice, bob", "[200 201]", sub} {
			if !strings.Contains(d, frag) {
				t.Fatalf("%s detail %q missing %q", verdict, d, frag)
			}
		}
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "same-origin stylesheet") ||
		!strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %q", d)
	}
	if firstGroup([]string{"", ""}) != "" ||
		firstGroup([]string{"", "x"}) != "x" {
		t.Fatalf("firstGroup edge mismatch")
	}
}
