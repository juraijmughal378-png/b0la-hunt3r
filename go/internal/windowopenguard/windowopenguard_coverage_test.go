package windowopenguard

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

const covCross = `<script>window.open("https://partner.example.net/x");</script>`

func TestCoverageStatusFilterAndAggregation(t *testing.T) {
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"https://app.example.test/dashboard", covCross))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, "https://app.example.test/dashboard", covCross),
		covExchange("alice", " get ", 201, "https://app.example.test/dashboard", covCross),
		covExchange("alice", "GET", 201, "https://app.example.test/dashboard", covCross),
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		entries[0].Method != "GET" || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if !reflect.DeepEqual(entries[0].Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(entries[0].Statuses, []int{201, 299}) {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageEmptyMalformedOversize(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %#v", entries)
	}
	cases := map[string][]models.Exchange{
		"empty body":   {page("https://app.example.test/dashboard", "")},
		"relative URL": {page("/dashboard", covCross)},
		"bad URL":      {page("https://exa mple.test/dashboard", covCross)},
		"bare open": {page("https://app.example.test/dashboard",
			`<script>open("https://partner.example.net/x")</script>`)},
		"other object open": {page("https://app.example.test/dashboard",
			`<script>modal.open("https://partner.example.net/x")</script>`)},
		"unbalanced": {page("https://app.example.test/dashboard",
			`<script>window.open("https://partner.example.net/x"</script>`)},
	}
	for name, exchanges := range cases {
		if entries := Analyze(exchanges); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
	late := strings.Repeat("x", maxBodyScan) + covCross
	if entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard", late),
	}); len(entries) != 0 {
		t.Fatalf("late entries = %+v", entries)
	}
}

func TestCoverageClassifyCall(t *testing.T) {
	cases := []struct {
		body    string
		verdict string
		shape   string
		loud    bool
	}{
		{`window.open("https://partner.example.net/x","_blank","opener")`,
			VerdictCrossOriginNoNoopener, "cross-origin:explicit-opener", true},
		{`window.open("http://app.example.test/x")`,
			VerdictCrossOriginNoNoopener, "cross-origin:no-noopener", true},
		{`window.open("//partner.example.net/x")`,
			VerdictCrossOriginNoNoopener, "cross-origin:no-noopener", true},
		{`window.open("//app.example.test/x")`,
			VerdictSameOrigin, "same-origin:no-noopener", false},
		{`self.open("/help","_blank","noreferrer")`,
			VerdictProtected, "same-origin:noopener", false},
		{`globalThis.open("https://partner.example.net/x","_blank","width=800,noopener=yes")`,
			VerdictProtected, "cross-origin:noopener", false},
		{`window.open("about:blank")`,
			VerdictOtherScheme, "blank-scheme", false},
		{`window.open("")`, VerdictOtherScheme, "blank-scheme", false},
		{`window.open()`, VerdictOtherScheme, "no-url-argument", false},
		{`window.open("data:text/html,hi")`,
			VerdictOtherScheme, "other-scheme", false},
		{"window.open(`https://partner.example.net/${id}`)",
			VerdictDynamicURL, "dynamic-url", false},
		{`window.open(base + "/x")`, VerdictDynamicURL, "dynamic-url", false},
		{`window.open("/x","_top")`, VerdictSameWindow, "target:_top", false},
		{`window.open("/x","_parent")`, VerdictSameWindow, "target:_parent", false},
		{`window.open(" JAVASCRIPT:run()")`,
			VerdictJavaScriptURL, "javascript-url", true},
		{`window.open("https://app.example.test:443/x")`,
			VerdictSameOrigin, "same-origin:no-noopener", false},
		{`window.open("https://app.example.test:8443/x")`,
			VerdictCrossOriginNoNoopener, "cross-origin:no-noopener", true},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/dashboard", tc.body),
		})
		if len(entries) != 1 || entries[0].Verdict != tc.verdict ||
			entries[0].Loud != tc.loud ||
			len(entries[0].Shapes) != 1 || entries[0].Shapes[0] != tc.shape {
			t.Fatalf("%q: entries = %+v", tc.body, entries)
		}
	}
	// Nested parens/commas inside arguments do not split early.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`window.open(makeURL(a, b), "_blank", "noopener")`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictDynamicURL {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortLoudFirstMethodTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		covExchange("alice", "POST", 200, "https://app.example.test/zeta",
			`window.open("/x")`),
		covExchange("alice", "GET", 200, "https://app.example.test/zeta",
			`window.open("/x")`),
		covExchange("alice", "GET", 200, "https://app.example.test/alpha", covCross),
	})
	if len(entries) != 3 || !entries[0].Loud ||
		entries[0].Template != "/alpha" ||
		entries[1].Method != "GET" || entries[2].Method != "POST" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageTemplateOfEdges(t *testing.T) {
	cases := map[string]string{
		"":                                       "/",
		"https://app.example.test":               "/",
		"://bad-url":                             "/",
		"https://app.example.test/dash;x":        "/dash",
		"https://app.example.test/users/42/dash": "/users/{id}/dash",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/dash": "/users/{id}/dash",
		"https://app.example.test/users/507f1f77bcf86cd799439011/dash":             "/users/{id}/dash",
		"https://app.example.test/users/gggggggggggggggggggggggg/dash":             "/users/gggggggggggggggggggggggg/dash",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
	if isAllDigits("") || !isAllDigits("007") || isAllDigits("07a") ||
		isIDShaped("") || isIDShaped("12a") {
		t.Fatalf("id-shape edge mismatch")
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "non-http(s)") {
		t.Fatalf("zero detail = %q", d)
	}
}

func TestCoverageDirectHelpers(t *testing.T) {
	if got := templateOf("https://app.example.test/;jsessionid=abc/dash"); got != "/dash" {
		t.Fatalf("templateOf matrix = %q", got)
	}
	for raw, want := range map[string]string{
		"https://app.example.test": "443", "http://app.example.test": "80",
		"ws://app.example.test": "80", "wss://app.example.test": "443",
		"ftp://app.example.test": "", "https://app.example.test:8443": "8443",
	} {
		u, _ := url.Parse(raw)
		if got := effectivePort(u); got != want {
			t.Fatalf("effectivePort(%q) = %q, want %q", raw, got, want)
		}
	}
	if args, ok := splitArgs(`"a\"b", [1,2], {x:1})`); !ok || len(args) != 3 {
		t.Fatalf("splitArgs = %v %v", args, ok)
	}
	if _, ok := splitArgs(`"unterminated`); ok {
		t.Fatalf("splitArgs unterminated ok")
	}
	if _, ok := literalArg(`"x`); ok {
		t.Fatalf("literalArg unbalanced ok")
	}
	if _, ok := literalArg(`x`); ok {
		t.Fatalf("literalArg bare ok")
	}
	pageURL, _ := url.Parse("https://app.example.test/dashboard")
	if got := originRelation(pageURL, "http://exa mple.test/x"); got != "other" {
		t.Fatalf("originRelation unparseable = %q", got)
	}
	// Protected blank window shape.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`window.open("about:blank","_blank","noopener")`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictProtected ||
		entries[0].Shapes[0] != "blank:noopener" {
		t.Fatalf("entries = %+v", entries)
	}
}
