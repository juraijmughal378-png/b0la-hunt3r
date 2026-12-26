package speculationguard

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
	covURL     = "https://app.example.test/home"
	covBody    = `<script type="speculationrules">{"prerender":[{"urls":["https://partner.example.test/x"]}]}</script>`
	covVerdict = VerdictCrossOriginPrerender
)

func TestCoverageRuleShapes(t *testing.T) {
	cases := []struct {
		name, pageURL, body, verdict, shape string
		loud                                bool
	}{
		{"prefetch with subresources cross", covURL,
			`<script type="speculationrules">{"prefetch_with_subresources":[{"urls":["https://cdn.example.test/p"]}]}</script>`,
			VerdictCrossOriginPrefetch, "prefetch-subresources:https:cross-origin", false},
		{"prefetch with subresources http loud", covURL,
			`<script type="speculationrules">{"prefetch_with_subresources":[{"urls":["http://cdn.example.test/p"]}]}</script>`,
			VerdictHTTPTarget, "prefetch-subresources:http:cross-origin", true},
		{"document prefetch", covURL,
			`<script type="speculationrules">{"prefetch":[{"source":"document","where":{"selector_matches":"a.next"}}]}</script>`,
			VerdictDocumentRules, "prefetch:document", false},
		// Wave 9: source/eagerness are exact enums; a
		// case/space variant invalidates the rule.
		{"document source case variant invalid", covURL,
			`<script type="speculationrules">{"prerender":[{"source":" Document ","eagerness":"IMMEDIATE"}]}</script>`,
			VerdictMalformed, "prerender:invalid-rule", false},
		{"non-string url", covURL,
			`<script type="speculationrules">{"prefetch":[{"urls":[42]}]}</script>`,
			VerdictMalformed, "prefetch:non-string-url", false},
		{"null url non-string", covURL,
			`<script type="speculationrules">{"prefetch":[{"urls":[null]}]}</script>`,
			VerdictMalformed, "prefetch:non-string-url", false},
		{"data url malformed", covURL,
			`<script type="speculationrules">{"prerender":[{"urls":["data:text/html,x"]}]}</script>`,
			VerdictMalformed, "prerender:data:opaque", false},
		{"empty url malformed", covURL,
			`<script type="speculationrules">{"prefetch":[{"urls":[""]}]}</script>`,
			VerdictMalformed, "prefetch:malformed:malformed", false},
		{"relative on http page loud", "http://app.example.test/home",
			`<script type="speculationrules">{"prefetch":[{"urls":["/next"]}]}</script>`,
			VerdictHTTPTarget, "prefetch:relative:same-origin", true},
		{"protocol-relative cross prerender loud", covURL,
			`<script type="speculationrules">{"prerender":[{"urls":["//partner.example.test/x"]}]}</script>`,
			VerdictCrossOriginPrerender, "prerender:protocol-relative:cross-origin", true},
		{"unknown eagerness invalidates rule", covURL,
			`<script type="speculationrules">{"prefetch":[{"urls":["/next"],"eagerness":"whenever"}]}</script>`,
			VerdictMalformed, "prefetch:invalid-rule", false},
		{"uppercase type", covURL,
			`<SCRIPT TYPE=" SpeculationRules ">{"prefetch":[{"urls":["/next"]}]}</SCRIPT>`,
			VerdictSameOriginTarget, "prefetch:relative:same-origin", false},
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

func TestCoverageEmptyRulesIgnored(t *testing.T) {
	for _, body := range []string{
		`<script type="speculationrules">{}</script>`,
		`<script type="speculationrules">{"prerender":[],"prefetch":[]}</script>`,
		`<script type="speculationrules">{"prerender":[{"source":"list","urls":[]}]}</script>`,
	} {
		if entries := Analyze([]models.Exchange{page(covURL, body)}); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", body, entries)
		}
	}
	// Blank JSON is malformed; a near-miss type is ignored
	// even though the word appears in the page.
	entries := Analyze([]models.Exchange{page(covURL,
		`<script type="speculationrules"> </script>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictMalformed {
		t.Fatalf("entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{page(covURL,
		`<p>speculationrules</p><script type="speculationrule">{"prerender":[{"urls":["https://partner.example.test/x"]}]}</script>`)})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageEagernessOfDirect(t *testing.T) {
	cases := map[string]string{
		"immediate": "immediate", " EAGER ": "", "eager": "eager",
		"moderate": "moderate", "conservative": "conservative",
		"": "", "whenever": "", "eagerly": "",
	}
	for raw, want := range cases {
		if got := eagernessOf(raw); got != want {
			t.Fatalf("eagernessOf(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestCoverageSortLoudFirstThenTemplateAndVerdict(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/zeta",
			`<script type="speculationrules">{"prerender":[{"urls":["https://partner.example.test/x","http://cdn.example.test/y"]}]}</script>`),
		page("https://app.example.test/alpha",
			`<script type="speculationrules">{"prefetch":[{"urls":["/next"]}]}</script>`),
	})
	// Loud beats template; within loud, verdict name
	// decides (cross_origin_prerender before http_target).
	if len(entries) != 3 ||
		entries[0].Verdict != VerdictCrossOriginPrerender ||
		entries[1].Verdict != VerdictHTTPTarget ||
		entries[2].Verdict != VerdictSameOriginTarget ||
		entries[2].Template != "/alpha" {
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

func TestCoverageShapesAggregated(t *testing.T) {
	body := `<script type="speculationrules">{"prefetch":[` +
		`{"urls":["/a"],"eagerness":"eager"},` +
		`{"urls":["/b"],"eagerness":"moderate"},` +
		`{"urls":["/c"],"eagerness":"eager"}]}</script>`
	entries := Analyze([]models.Exchange{page(covURL, body)})
	e := verdicts(entries)[VerdictSameOriginTarget]
	if e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	want := []string{
		"prefetch:relative:same-origin:eager",
		"prefetch:relative:same-origin:moderate",
	}
	if !reflect.DeepEqual(e.Shapes, want) {
		t.Fatalf("shapes = %v, want %v", e.Shapes, want)
	}
}

func TestCoverageRootPageTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test", covBody),
	})
	e := verdicts(entries)[VerdictCrossOriginPrerender]
	if e.Template != "/" || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageDetailVariants(t *testing.T) {
	base := Entry{Template: "/home", Method: "GET",
		Identities: []string{"alice", "bob"}, Hits: 3,
		Statuses: []int{200, 201}, Shapes: []string{"prerender:https:cross-origin"}}
	wantSub := map[string]string{
		VerdictHTTPTarget:           "plain http",
		VerdictCrossOriginPrerender: "prerendering a cross-origin page",
		VerdictCrossOriginPrefetch:  "prefetching cross-origin targets",
		VerdictSameOriginTarget:     "same-origin targets",
		VerdictDocumentRules:        "document-source speculation rules",
		VerdictMalformed:            "malformed speculation rules",
	}
	for verdict, sub := range wantSub {
		e := base
		e.Verdict = verdict
		d := e.Detail()
		for _, frag := range []string{"GET /home", "prerender:https:cross-origin",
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
		// Wave 60 pin change (strengthening, not weakening):
		// browsers ignore extra slashes in a special-scheme
		// authority, so http:///no-host names host no-host
		// and is a loud http target, not malformed.
		{"http:///no-host", "http", "http", "cross-origin"},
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
