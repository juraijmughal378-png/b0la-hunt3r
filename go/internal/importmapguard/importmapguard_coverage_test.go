package importmapguard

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
	covBody    = `<script type="importmap">{"imports":{"a":"http://cdn.example.test/a.js"}}</script>`
	covVerdict = VerdictHTTPTarget
)

func TestCoverageTargetShapes(t *testing.T) {
	cases := []struct {
		name, pageURL, body, verdict, shape string
		loud                                bool
	}{
		{"blob loud", covURL,
			`<script type="importmap">{"imports":{"a":"blob:https://app.example.test/id"}}</script>`,
			VerdictOpaqueTarget, "imports:blob", true},
		{"javascript scheme malformed", covURL,
			`<script type="importmap">{"imports":{"a":"javascript:alert(1)"}}</script>`,
			VerdictMalformed, "imports:other-scheme", false},
		{"empty target malformed", covURL,
			`<script type="importmap">{"imports":{"a":""}}</script>`,
			VerdictMalformed, "imports:malformed", false},
		{"non-string target", covURL,
			`<script type="importmap">{"imports":{"a":42}}</script>`,
			VerdictMalformed, "imports:non-string-target", false},
		{"non-string scope target", covURL,
			`<script type="importmap">{"scopes":{"/x/":{"a":null}}}</script>`,
			VerdictMalformed, "scopes:non-string-target", false},
		{"relative on http page loud", "http://app.example.test/app",
			`<script type="importmap">{"imports":{"a":"/a.js"}}</script>`,
			VerdictHTTPTarget, "imports:relative:same-origin", true},
		{"protocol-relative cross https quiet", covURL,
			`<script type="importmap">{"imports":{"a":"//cdn.example.test/a.js"}}</script>`,
			VerdictCrossOriginTarget, "imports:protocol-relative:cross-origin:no-integrity", false},
		{"protocol-relative on http page loud", "http://app.example.test/app",
			`<script type="importmap">{"imports":{"a":"//cdn.example.test/a.js"}}</script>`,
			VerdictHTTPTarget, "imports:protocol-relative:cross-origin", true},
		{"http same host loud", covURL,
			`<script type="importmap">{"imports":{"a":"http://app.example.test/a.js"}}</script>`,
			VerdictHTTPTarget, "imports:http:cross-origin", true},
		{"uppercase type and scheme", covURL,
			`<SCRIPT TYPE=" ImportMap ">{"imports":{"a":"HTTP://cdn.example.test/a.js"}}</SCRIPT>`,
			VerdictHTTPTarget, "imports:http:cross-origin", true},
		{"scope http loud", covURL,
			`<script type="importmap">{"scopes":{"https://app.example.test/admin/":{"a":"http://cdn.example.test/a.js"}}}</script>`,
			VerdictHTTPTarget, "scopes:http:cross-origin", true},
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

func TestCoverageEmptyMapsIgnored(t *testing.T) {
	for _, body := range []string{
		`<script type="importmap">{}</script>`,
		`<script type="importmap">{"imports":{}}</script>`,
		`<script type="importmap">{"imports":null,"scopes":null}</script>`,
		`<script type="importmap">   </script>`,
		`<script type="importmap"></script>`,
	} {
		entries := Analyze([]models.Exchange{page(covURL, body)})
		// Empty maps inventory nothing; a blank body is
		// malformed JSON, which is itself the signal.
		if strings.Contains(body, "{}") || strings.Contains(body, "null") {
			if len(entries) != 0 {
				t.Fatalf("%s: entries = %+v", body, entries)
			}
		} else if len(entries) != 1 || entries[0].Verdict != VerdictMalformed {
			t.Fatalf("%s: entries = %+v", body, entries)
		}
	}
	// A script with no type, or a near-miss type, is not
	// an import map even if the word appears in the page.
	entries := Analyze([]models.Exchange{page(covURL,
		`<p>importmap</p><script>{"imports":{"a":"http://cdn.example.test/a.js"}}</script>`+
			`<script type="importmaps">{"imports":{"a":"http://cdn.example.test/a.js"}}</script>`)})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortLoudFirstThenTemplateAndVerdict(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/zeta",
			`<script type="importmap">{"imports":{"a":"data:text/javascript,x","b":"http://cdn.example.test/b.js"}}</script>`),
		page("https://app.example.test/alpha",
			`<script type="importmap">{"imports":{"a":"/a.js"}}</script>`),
	})
	// Loud beats template order; within loud, verdict
	// name decides (http before opaque).
	if len(entries) != 3 || entries[0].Verdict != VerdictHTTPTarget ||
		entries[1].Verdict != VerdictOpaqueTarget ||
		entries[2].Verdict != VerdictSameOriginTarget ||
		entries[2].Template != "/alpha" {
		t.Fatalf("entries = %+v", entries)
	}
	// Same loudness/method/verdict: template decides.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/zeta", covBody),
		page("https://app.example.test/alpha", covBody),
	})
	if len(entries) != 2 || entries[0].Template != "/alpha" ||
		entries[1].Template != "/zeta" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageMultipleScriptsShapesAggregated(t *testing.T) {
	body := `<script type="importmap">{"imports":{"a":"http://cdn.example.test/a.js"}}</script>` +
		`<script type="importmap">{"scopes":{"/x/":{"b":"http://cdn.example.test/b.js"}},` +
		`"imports":{"c":"http://cdn.example.test/c.js"}}</script>`
	entries := Analyze([]models.Exchange{page(covURL, body)})
	e := verdicts(entries)[VerdictHTTPTarget]
	if e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	want := []string{"imports:http:cross-origin", "scopes:http:cross-origin"}
	if !reflect.DeepEqual(e.Shapes, want) {
		t.Fatalf("shapes = %v, want %v", e.Shapes, want)
	}
}

func TestCoverageRootPageTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test", covBody),
	})
	e := verdicts(entries)[VerdictHTTPTarget]
	if e.Template != "/" || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageDetailVariants(t *testing.T) {
	base := Entry{Template: "/app", Method: "GET",
		Identities: []string{"alice", "bob"}, Hits: 3,
		Statuses: []int{200, 201}, Shapes: []string{"imports:http:cross-origin"}}
	wantSub := map[string]string{
		VerdictHTTPTarget:        "plain http",
		VerdictOpaqueTarget:      "data:/blob:",
		VerdictCrossOriginTarget: "cross-origin https target",
		VerdictSameOriginTarget:  "same-origin targets",
		VerdictMalformed:         "malformed import map",
	}
	for verdict, sub := range wantSub {
		e := base
		e.Verdict = verdict
		d := e.Detail()
		for _, frag := range []string{"GET /app", "imports:http:cross-origin",
			"3 hit(s)", "alice, bob", "[200 201]", sub} {
			if !strings.Contains(d, frag) {
				t.Fatalf("%s detail %q missing %q", verdict, d, frag)
			}
		}
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "unrecognised verdict") ||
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
