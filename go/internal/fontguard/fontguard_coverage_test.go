package fontguard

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

const (
	covURL     = "https://app.example.test/app"
	covBody    = `<style>@font-face{font-family:X;src:url("http://cdn.example.test/x.woff2") format("woff2");font-display:swap}</style>`
	covVerdict = VerdictHTTPFont
)

func TestCoverageFontShapes(t *testing.T) {
	cases := []struct {
		name, pageURL, body, verdict, shape string
		loud                                bool
	}{
		{"http font on http page cross quiet", "http://app.example.test/app",
			`<style>@font-face{src:url(http://cdn.example.test/x.woff2);font-display:swap}</style>`,
			VerdictCrossOriginNoCORSHint, "src:http:cross-origin:no-format:display-swap", false},
		{"http font on http page same quiet", "http://app.example.test/app",
			`<style>@font-face{src:url(http://app.example.test/x.woff2);font-display:swap}</style>`,
			VerdictSameOriginFont, "src:http:same-origin:no-format:display-swap", false},
		{"relative on http page quiet", "http://app.example.test/app",
			`<style>@font-face{src:url(/x.woff2);font-display:swap}</style>`,
			VerdictSameOriginFont, "src:relative:same-origin:no-format:display-swap", false},
		{"protocol-relative cross", covURL,
			`<style>@font-face{src:url(//fonts.example.test/x.woff);font-display:block}</style>`,
			VerdictCrossOriginNoCORSHint, "src:protocol-relative:cross-origin:no-format:display-block", false},
		{"blob malformed", covURL,
			`<style>@font-face{src:url(blob:https://app.example.test/id);font-display:swap}</style>`,
			VerdictMalformed, "src:blob:opaque:no-format:display-swap", false},
		{"javascript malformed", covURL,
			`<style>@font-face{src:url("javascript:alert(1)");font-display:swap}</style>`,
			VerdictMalformed, "src:other-scheme:opaque:no-format:display-swap", false},
		{"empty url malformed", covURL,
			`<style>@font-face{src:url();font-display:swap}</style>`,
			VerdictMalformed, "src:malformed:malformed:no-format:display-swap", false},
		{"uppercase css", covURL,
			`<STYLE>@FONT-FACE{SRC:URL(HTTP://cdn.example.test/x.woff2) FORMAT("WOFF2");FONT-DISPLAY:SWAP}</STYLE>`,
			VerdictHTTPFont, "src:http:cross-origin:woff2:display-swap", true},
		{"single-quoted url and format", covURL,
			`<style>@font-face{src:url('/x.ttf') format('truetype');font-display:auto}</style>`,
			VerdictSameOriginFont, "src:relative:same-origin:truetype:display-auto", false},
		{"unknown format and display", covURL,
			`<style>@font-face{src:url(/x.zzz) format("banana");font-display:whenever}</style>`,
			VerdictSameOriginFont, "src:relative:same-origin:other-format:display-other", false},
		{"unquoted data uri with semicolon", covURL,
			`<style>@font-face{src:url(data:font/woff2;base64,AAAA) format("woff2");font-display:swap}</style>`,
			VerdictDataFont, "src:data:woff2:display-swap", false},
		{"css file body", "https://app.example.test/css/site.css",
			`@font-face{font-family:X;src:url(../fonts/x.woff2);font-display:swap}`,
			VerdictSameOriginFont, "src:relative:same-origin:no-format:display-swap", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries := Analyze([]models.Exchange{page(tc.pageURL, tc.body)})
			if len(entries) != 1 || entries[0].Verdict != tc.verdict ||
				entries[0].Loud != tc.loud ||
				len(entries[0].Shapes) != 1 || entries[0].Shapes[0] != tc.shape {
				t.Fatalf("entries = %+v, want %s %s loud=%v",
					entries, tc.verdict, tc.shape, tc.loud)
			}
		})
	}
}

func TestCoverageMultipleSourcesAndDecls(t *testing.T) {
	// Fallback list in one declaration, plus a second
	// src declaration (the old IE pattern): every source
	// is judged, shapes merge sorted.
	body := `<style>@font-face{font-family:X;` +
		`src:url(/x.eot);` +
		`src:url(/x.woff2) format("woff2"),url(/x.woff) format("woff");` +
		`font-display:swap}</style>`
	entries := Analyze([]models.Exchange{page(covURL, body)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginFont ||
		entries[0].Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	want := []string{
		"src:relative:same-origin:no-format:display-swap",
		"src:relative:same-origin:woff2:display-swap",
		"src:relative:same-origin:woff:display-swap",
	}
	// Sorted: "woff2:" precedes "woff:" (digit < colon).
	if !reflect.DeepEqual(entries[0].Shapes, want) {
		t.Fatalf("shapes = %v, want %v", entries[0].Shapes, want)
	}
}

func TestCoverageIgnoredBodies(t *testing.T) {
	// Hardening wave 7: an unclosed @font-face block is
	// closed by EOF in CSS, so it is inventoried (the old
	// ignored-body pin is corrected).
	entries := Analyze([]models.Exchange{page(covURL,
		`<style>@font-face{font-family:X;src:url(/x.woff2);font-display:swap</style>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginFont {
		t.Fatalf("unclosed block entries = %+v", entries)
	}
	for _, body := range []string{
		`<style>body{font-family:X}</style>`,
		`<p>@font-face</p>`,
	} {
		entries := Analyze([]models.Exchange{page(covURL, body)})
		if body == `<p>@font-face</p>` {
			// The word alone, with no block, inventories
			// nothing.
			if len(entries) != 0 {
				t.Fatalf("%s: entries = %+v", body, entries)
			}
			continue
		}
		if len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", body, entries)
		}
	}
}

func TestCoverageDisplayAndFormatDirect(t *testing.T) {
	displays := map[string]string{
		`font-display:swap`:     "display-swap",
		`;font-display: BLOCK`:  "display-block",
		`font-display:fallback`: "display-fallback",
		`font-display:optional`: "display-optional",
		`font-display:auto`:     "display-auto",
		`font-display:banana`:   "display-other",
		`font-family:X`:         "no-display",
		``:                      "no-display",
	}
	for block, want := range displays {
		if got := displayCategory(block); got != want {
			t.Fatalf("displayCategory(%q) = %q, want %q", block, got, want)
		}
	}
	formats := map[string]string{
		"": "no-format", "woff2": "woff2", " WOFF ": "woff",
		"truetype": "truetype", "opentype": "opentype",
		"embedded-opentype": "embedded-opentype", "svg": "svg",
		"collection": "collection", "banana": "other-format",
	}
	for raw, want := range formats {
		if got := formatCategory(raw); got != want {
			t.Fatalf("formatCategory(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestCoverageCORSHintHostsDirect(t *testing.T) {
	pageURL, _ := url.Parse(covURL)
	body := `<link rel="preconnect" href="https://fonts.example.test" crossorigin>` +
		`<link rel="preconnect" href="https://noflag.example.test">` +
		`<link rel="dns-prefetch" href="https://dns.example.test" crossorigin>` +
		`<link rel="alternate preconnect" href="//multi.example.test" crossorigin>` +
		`<link rel="preconnect" crossorigin>` +
		`<link href="https://norel.example.test" crossorigin>` +
		`<link rel="preconnect" href="data:text/plain,x" crossorigin>`
	hosts := corsHintHosts(pageURL, body)
	want := map[string]bool{
		"https|fonts.example.test": true,
		"https|multi.example.test": true,
	}
	if !reflect.DeepEqual(hosts, want) {
		t.Fatalf("hosts = %v, want %v", hosts, want)
	}
}

func TestCoverageSortLoudFirstThenTemplateAndVerdict(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/zeta", covBody),
		page("https://app.example.test/alpha",
			`<style>@font-face{src:url(/x.woff2);font-display:swap}</style>`),
	})
	if len(entries) != 2 || entries[0].Verdict != VerdictHTTPFont ||
		entries[0].Template != "/zeta" || entries[1].Template != "/alpha" {
		t.Fatalf("entries = %+v", entries)
	}
	// Same loudness/method/template: verdict name decides
	// (data_font before same_origin_font).
	entries = Analyze([]models.Exchange{page(covURL,
		`<style>@font-face{src:url("data:font/woff2;base64,AAAA");font-display:swap}`+
			`@font-face{src:url(/x.woff2);font-display:swap}</style>`)})
	if len(entries) != 2 || entries[0].Verdict != VerdictDataFont ||
		entries[1].Verdict != VerdictSameOriginFont {
		t.Fatalf("entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/zeta", covBody),
		page("https://app.example.test/alpha", covBody),
	})
	if len(entries) != 2 || entries[0].Template != "/alpha" ||
		entries[1].Template != "/zeta" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageRootPageTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test", covBody),
	})
	e := verdicts(entries)[VerdictHTTPFont]
	if e.Template != "/" || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageDetailVariants(t *testing.T) {
	base := Entry{Template: "/app", Method: "GET",
		Identities: []string{"alice", "bob"}, Hits: 3,
		Statuses: []int{200, 201},
		Shapes:   []string{"src:http:cross-origin:woff2:display-swap"}}
	wantSub := map[string]string{
		VerdictHTTPFont:              "plain http on an https page",
		VerdictCrossOriginNoCORSHint: "no crossorigin preconnect hint",
		VerdictCrossOriginFont:       "with a crossorigin preconnect hint",
		VerdictDataFont:              "data: sources",
		VerdictSameOriginFont:        "same-origin or local fonts",
		VerdictNoFontDisplay:         "without font-display",
		VerdictMalformed:             "no parseable src",
	}
	for verdict, sub := range wantSub {
		e := base
		e.Verdict = verdict
		d := e.Detail()
		for _, frag := range []string{"GET /app",
			"src:http:cross-origin:woff2:display-swap",
			"3 hit(s)", "alice, bob", "[200 201]", sub} {
			if !strings.Contains(d, frag) {
				t.Fatalf("%s detail %q missing %q", verdict, d, frag)
			}
		}
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "same-origin or local fonts") ||
		!strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %q", d)
	}
}

func TestCoverageStatusFilterBoundaries(t *testing.T) {
	// Only 2xx responses are inventoried; 199 and 300 are
	// the nearest excluded neighbours, 201/299 included.
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			covURL, covBody))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, covURL, covBody),
		covExchange("alice", "GET", 201, covURL, covBody),
		covExchange("alice", "GET", 201, covURL, covBody),
	})
	e, ok := verdicts(entries)[covVerdict]
	if !ok || e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	// Identities and statuses are deduplicated and sorted.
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
		"empty body":   {page(covURL, "")},
		"plain text":   {page(covURL, `<p>hello</p>`)},
		"relative URL": {page("/page", covBody)},
		"hostless URL": {page("page", covBody)},
		"bad URL":      {page("https://exa mple.test/page", covBody)},
		"control URL":  {page("https://app.example.test/pa\x7fge", covBody)},
	}
	for name, exchanges := range cases {
		if entries := Analyze(exchanges); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}

func TestCoverageOversizeBodyTruncation(t *testing.T) {
	// A signal wholly beyond the scan cap is not seen.
	late := strings.Repeat("x", maxBodyScan) + covBody
	if entries := Analyze([]models.Exchange{
		page(covURL, late),
	}); len(entries) != 0 {
		t.Fatalf("late entries = %+v", entries)
	}
	// A signal before the cap counts once; an identical
	// one after the cap must not add a second hit.
	body := covBody + strings.Repeat("x", maxBodyScan) + covBody
	entries := Analyze([]models.Exchange{page(covURL, body)})
	if e := verdicts(entries)[covVerdict]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortByMethod(t *testing.T) {
	entries := Analyze([]models.Exchange{
		covExchange("alice", "POST", 200, covURL, covBody),
		covExchange("alice", "GET", 200, covURL, covBody),
	})
	if len(entries) != 2 || entries[0].Method != "GET" ||
		entries[1].Method != "POST" {
		t.Fatalf("entries = %+v", entries)
	}
	// Method is trimmed/upper-cased before grouping.
	entries = Analyze([]models.Exchange{
		covExchange("alice", " get ", 200, covURL, covBody),
		covExchange("bob", "GET", 200, covURL, covBody),
	})
	if len(entries) != 1 || entries[0].Method != "GET" ||
		entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageClassifyTargetDirect(t *testing.T) {
	pageURL, _ := url.Parse("https://app.example.test/page")
	cases := []struct {
		raw, form, scheme, relation string
	}{
		{"", "malformed", "", "malformed"},
		{"   ", "malformed", "", "malformed"},
		{"data:text/javascript,alert(1)", "data", "data", "opaque"},
		{"DATA:font/woff2;base64,AAAA", "data", "data", "opaque"},
		{"blob:https://app.example.test/1234", "blob", "blob", "opaque"},
		{"javascript:alert(1)", "other-scheme", "javascript", "opaque"},
		{"mailto:a@example.test", "other-scheme", "mailto", "opaque"},
		{"https://app.example.test/x.js", "https", "https", "same-origin"},
		{"https://app.example.test:443/x.js", "https", "https", "same-origin"},
		{"https://cdn.example.test/x.js", "https", "https", "cross-origin"},
		{"https://app.example.test:8443/x.js", "https", "https", "cross-origin"},
		{"http://app.example.test/x.js", "http", "http", "cross-origin"},
		{"http:///no-host", "http", "http", "cross-origin"}, // hardening wave 7: WHATWG authority parsing
		{"https://exa mple.test/x.js", "malformed", "https", "malformed"},
		{"//cdn.example.test/x.js", "protocol-relative", "https", "cross-origin"},
		{"//app.example.test/x.js", "protocol-relative", "https", "same-origin"},
		{"/x.js", "relative", "https", "same-origin"},
		{"x.js", "relative", "https", "same-origin"},
		{"../x.js", "relative", "https", "same-origin"},
		{"%zz", "malformed", "", "malformed"},
		{"https://exa\x7fmple.test/x.js", "malformed", "https", "malformed"},
	}
	for _, tc := range cases {
		got := classifyTarget(pageURL, tc.raw)
		if got.Form != tc.form || got.Scheme != tc.scheme ||
			got.Relation != tc.relation {
			t.Fatalf("classifyTarget(%q) = %+v, want %s/%s/%s",
				tc.raw, got, tc.form, tc.scheme, tc.relation)
		}
	}
	// Relative and protocol-relative targets inherit an
	// http page's scheme.
	httpPage, _ := url.Parse("http://app.example.test/page")
	if got := classifyTarget(httpPage, "/x.js"); got.Scheme != "http" ||
		got.Relation != "same-origin" {
		t.Fatalf("http relative = %+v", got)
	}
	if got := classifyTarget(httpPage, "//app.example.test:80/x.js"); got.Scheme != "http" ||
		got.Relation != "same-origin" {
		t.Fatalf("http protocol-relative = %+v", got)
	}
	if got := classifyTarget(httpPage, "http://app.example.test:80/x.js"); got.Relation != "same-origin" {
		t.Fatalf("http default port = %+v", got)
	}
}

func TestCoverageAttrHelpersDirect(t *testing.T) {
	tag := `<link rel="preconnect" href='https://cdn.example.test' crossorigin>`
	if v, ok := attrValue(tag, "rel"); !ok || v != "preconnect" {
		t.Fatalf("rel = %q %v", v, ok)
	}
	if v, ok := attrValue(tag, "href"); !ok || v != "https://cdn.example.test" {
		t.Fatalf("href = %q %v", v, ok)
	}
	if _, ok := attrValue(tag, "hreflang"); ok {
		t.Fatalf("hreflang unexpectedly present")
	}
	if !hasAttr(tag, "crossorigin") || hasAttr(tag, "integrity") {
		t.Fatalf("hasAttr mismatch")
	}
	// Empty quoted value is present but empty; unquoted
	// values and valued boolean attributes both parse.
	if v, ok := attrValue(`<link rel="" href=/x>`, "rel"); !ok || v != "" {
		t.Fatalf("empty rel = %q %v", v, ok)
	}
	if v, ok := attrValue(`<link rel="" href=/x>`, "href"); !ok || v != "/x" {
		t.Fatalf("unquoted href = %q %v", v, ok)
	}
	if !hasAttr(`<link crossorigin="anonymous">`, "crossorigin") {
		t.Fatalf("valued crossorigin not detected")
	}
	if !hasAttr(`<link crossorigin/>`, "crossorigin") {
		t.Fatalf("self-closing crossorigin not detected")
	}
	// A longer attribute name must not match its prefix.
	if hasAttr(`<link crossoriginx>`, "crossorigin") {
		t.Fatalf("crossoriginx matched crossorigin")
	}
}

func TestCoverageTemplateOfEdges(t *testing.T) {
	cases := map[string]string{
		"":                                      "/",
		"https://app.example.test":              "/",
		"https://app.example.test/":             "/",
		"://bad-url":                            "/",
		"https://app.example.test/page":         "/page",
		"https://app.example.test/page?next=/x": "/page",
		"https://app.example.test//page//":      "/page",
		"https://app.example.test/page;jsessionid=abc123":                          "/page",
		"https://app.example.test/;jsessionid=abc123/page":                         "/page",
		"https://app.example.test/;jsessionid=abc123":                              "/",
		"https://app.example.test/users/42/page":                                   "/users/{id}/page",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/page": "/users/{id}/page",
		"https://app.example.test/users/507f1f77bcf86cd799439011/page":             "/users/{id}/page",
		"https://app.example.test/users/507F1F77BCF86CD799439011/page":             "/users/{id}/page",
		"https://app.example.test/users/gggggggggggggggggggggggg/page":             "/users/gggggggggggggggggggggggg/page",
		"https://app.example.test/users/507f1f77bcf86cd79943901/page":              "/users/{id}/page",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestCoverageIsIDShapedDirect(t *testing.T) {
	cases := map[string]bool{
		"":                                     false,
		"0":                                    true,
		"123456":                               true,
		"12a":                                  false,
		"page":                                 false,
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

func TestCoverageOriginRelationDirect(t *testing.T) {
	pageURL, _ := url.Parse("https://app.example.test/page")
	rel, _ := url.Parse("/x.js")
	if got := originRelation(pageURL, rel); got != "same-origin" {
		t.Fatalf("relative originRelation = %q", got)
	}
	ftp, _ := url.Parse("ftp://app.example.test/x")
	if got := effectivePort(ftp); got != "" {
		t.Fatalf("ftp effectivePort = %q", got)
	}
	https, _ := url.Parse("https://app.example.test/x")
	if got := effectivePort(https); got != "443" {
		t.Fatalf("https effectivePort = %q", got)
	}
	httpURL, _ := url.Parse("http://app.example.test/x")
	if got := effectivePort(httpURL); got != "80" {
		t.Fatalf("http effectivePort = %q", got)
	}
	explicit, _ := url.Parse("https://app.example.test:8443/x")
	if got := effectivePort(explicit); got != "8443" {
		t.Fatalf("explicit effectivePort = %q", got)
	}
}
