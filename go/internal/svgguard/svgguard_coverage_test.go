package svgguard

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

const covSVG = `<svg onload="x()"><circle r="1"/></svg>`

func TestCoverageStatusFilterBoundaries(t *testing.T) {
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"https://app.example.test/icon.svg", covSVG))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, "https://app.example.test/icon.svg", covSVG),
		covExchange("alice", "GET", 201, "https://app.example.test/icon.svg", covSVG),
		covExchange("alice", "GET", 201, "https://app.example.test/icon.svg", covSVG),
	})
	e := verdicts(entries)[VerdictEventHandler]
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
		"empty body":   {page("https://app.example.test/icon.svg", "")},
		"no svg":       {page("https://app.example.test/icon.svg", `<p>svg</p>`)},
		"unclosed":     {page("https://app.example.test/page", `<svg onload="x()">`)},
		"relative URL": {page("/icon.svg", covSVG)},
		"hostless URL": {page("icon.svg", covSVG)},
		"bad URL":      {page("https://exa mple.test/icon.svg", covSVG)},
		"control URL":  {page("https://app.example.test/ic\x7fon.svg", covSVG)},
	}
	for name, exchanges := range cases {
		if entries := Analyze(exchanges); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}

func TestCoverageServedByContentTypeAndUnclosed(t *testing.T) {
	ex := page("https://app.example.test/download?id=1",
		`<svg onload="x()"><circle r="1"/>`)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Type", Present: true, Value: "image/svg+xml"},
	}
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictEventHandler ||
		entries[0].Shapes[0] != "served:event-handler:onload" {
		t.Fatalf("entries = %+v", entries)
	}
	// Upper-case .SVG path is still a served SVG.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/ICON.SVG", `<svg><circle r="1"/></svg>`),
	})
	if len(entries) != 1 || entries[0].Shapes[0] != "served:clean" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageOversizeBodyTruncation(t *testing.T) {
	late := strings.Repeat("x", maxBodyScan) + covSVG
	if entries := Analyze([]models.Exchange{
		page("https://app.example.test/icon.svg", late),
	}); len(entries) != 0 {
		t.Fatalf("late svg entries = %+v", entries)
	}
	body := covSVG + strings.Repeat("x", maxBodyScan) + covSVG
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/icon.svg", body),
	})
	if e := verdicts(entries)[VerdictEventHandler]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageMultipleBlocksAndFeatures(t *testing.T) {
	body := `<svg><script>a()</script><script>b()</script>` +
		`<foreignObject><div>x</div></foreignObject></svg>` +
		`<svg><rect width="1"/></svg>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page", body),
	})
	by := verdicts(entries)
	if by[VerdictScriptInSVG].Hits != 2 ||
		by[VerdictForeignObject].Hits != 1 ||
		by[VerdictCleanSVG].Hits != 1 || len(entries) != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	// Loud entries sort before quiet ones.
	if !entries[0].Loud || entries[len(entries)-1].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageJavaScriptTargetNormalisation(t *testing.T) {
	cases := map[string]bool{
		"javascript:x()":        true,
		"JaVaScRiPt:x()":        true,
		"  javascript:x()":      true,
		"java\tscript:x()":      true,
		"&#106;avascript:x()":   true,
		"&#x6a;avascript:x()":   true,
		"javascript":            false, // no colon: a relative path
		"https://example.test/": false,
		"/javascript:x":         false,
		"data:text/html,x":      false,
		"":                      false,
		"&#99999999;avascript:": false,
		"&#xzz;avascript:":      false,
	}
	for raw, want := range cases {
		if got := isJavaScriptTarget(raw); got != want {
			t.Fatalf("isJavaScriptTarget(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestCoverageSortMethodAndTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		covExchange("alice", "POST", 200, "https://app.example.test/a.svg",
			`<svg><circle r="1"/></svg>`),
		covExchange("alice", "GET", 200, "https://app.example.test/z.svg",
			`<svg onload="x()"></svg>`),
		covExchange("alice", "GET", 200, "https://app.example.test/a.svg",
			`<svg><circle r="1"/></svg>`),
	})
	if len(entries) != 3 || !entries[0].Loud ||
		entries[1].Method != "GET" || entries[2].Method != "POST" {
		t.Fatalf("entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		covExchange("alice", " get ", 200, "https://app.example.test/a.svg",
			`<svg><circle r="1"/></svg>`),
		covExchange("bob", "GET", 200, "https://app.example.test/a.svg",
			`<svg><circle r="1"/></svg>`),
	})
	if len(entries) != 1 || entries[0].Method != "GET" ||
		entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageTemplateOfEdges(t *testing.T) {
	cases := map[string]string{
		"":                                      "/",
		"https://app.example.test":              "/",
		"://bad-url":                            "/",
		"https://app.example.test/icon.svg":     "/icon.svg",
		"https://app.example.test/icon.svg?x=1": "/icon.svg",
		"https://app.example.test//icon.svg//":  "/icon.svg",
		"https://app.example.test/icon.svg;jsessionid=abc":                             "/icon.svg",
		"https://app.example.test/;jsessionid=abc/icon.svg":                            "/icon.svg",
		"https://app.example.test/;jsessionid=abc":                                     "/",
		"https://app.example.test/users/42/icon.svg":                                   "/users/{id}/icon.svg",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/icon.svg": "/users/{id}/icon.svg",
		"https://app.example.test/users/507f1f77bcf86cd799439011/icon.svg":             "/users/{id}/icon.svg",
		"https://app.example.test/users/gggggggggggggggggggggggg/icon.svg":             "/users/gggggggggggggggggggggggg/icon.svg",
		"https://app.example.test/users/507f1f77bcf86cd79943901/icon.svg":              "/users/507f1f77bcf86cd79943901/icon.svg",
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
		"icon":                                 false,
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
	base := Entry{Template: "/icon.svg", Method: "GET",
		Identities: []string{"alice", "bob"}, Hits: 3,
		Statuses: []int{200, 201}, Shapes: []string{"served:clean"}}
	wantSub := map[string]string{
		VerdictScriptInSVG:    "<script> element",
		VerdictEventHandler:   "on* event handlers",
		VerdictJavaScriptHref: "javascript: href",
		VerdictForeignObject:  "<foreignObject>",
		VerdictCleanSVG:       "clean SVG",
	}
	for verdict, sub := range wantSub {
		e := base
		e.Verdict = verdict
		d := e.Detail()
		for _, frag := range []string{"GET /icon.svg", "served:clean",
			"3 hit(s)", "alice, bob", "[200 201]", sub} {
			if !strings.Contains(d, frag) {
				t.Fatalf("%s detail %q missing %q", verdict, d, frag)
			}
		}
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "clean SVG") ||
		!strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %q", d)
	}
	if firstGroup([]string{"", ""}) != "" ||
		firstGroup([]string{"", "x"}) != "x" {
		t.Fatalf("firstGroup edge mismatch")
	}
}
