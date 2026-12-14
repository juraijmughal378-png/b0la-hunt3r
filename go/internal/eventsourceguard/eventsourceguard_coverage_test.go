package eventsourceguard

import (
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// covExchange builds an exchange with explicit identity,
// method and status for aggregation/filter tests.
func covExchange(identity, method string, status int, rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method,
		Status: status, URL: rawURL, ResponseBody: body}
}

const covLoudBody = `<script>new EventSource("https://api.other.example.test/stream", {withCredentials: true})</script>`

func TestCoverageStatusFilterBoundaries(t *testing.T) {
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"https://app.example.test/x", covLoudBody))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, "https://app.example.test/x", covLoudBody),
		covExchange("alice", "GET", 201, "https://app.example.test/x", covLoudBody),
		covExchange("alice", "GET", 201, "https://app.example.test/x", covLoudBody),
	})
	e, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]
	if !ok || e.Hits != 3 || !e.Loud {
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
		"empty body":          {page("https://app.example.test/x", "")},
		"no api":              {page("https://app.example.test/x", `<p>hello</p>`)},
		"relative URL":        {page("/x", covLoudBody)},
		"hostless URL":        {page("x", covLoudBody)},
		"bad URL":             {page("https://exa mple.test/x", covLoudBody)},
		"unclosed nonliteral": {page("https://app.example.test/x", `<script>new EventSource(url, {withCredentials: true}</script>`)},
		"no args":             {page("https://app.example.test/x", `<script>new EventSource()</script>`)},
	}
	for name, exchanges := range cases {
		if entries := Analyze(exchanges); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}

func TestCoverageOversizeBodyTruncation(t *testing.T) {
	late := strings.Repeat("x", maxBodyScan) + covLoudBody
	if entries := Analyze([]models.Exchange{
		page("https://app.example.test/x", late),
	}); len(entries) != 0 {
		t.Fatalf("late entries = %+v", entries)
	}
	body := covLoudBody + strings.Repeat("x", maxBodyScan) + covLoudBody
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/x", body),
	})
	if e := verdicts(entries)[VerdictCredentialedCrossOrigin]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortLoudFirstThenMethod(t *testing.T) {
	entries := Analyze([]models.Exchange{
		covExchange("alice", "POST", 200, "https://app.example.test/aaa", `<script>new EventSource("/stream")</script>`),
		covExchange("alice", "GET", 200, "https://app.example.test/zzz", covLoudBody),
	})
	if len(entries) < 2 || !entries[0].Loud ||
		entries[0].Template != "/zzz" {
		t.Fatalf("entries = %+v", entries)
	}
	// Method is trimmed/upper-cased before grouping.
	entries = Analyze([]models.Exchange{
		covExchange("alice", " get ", 200, "https://app.example.test/x", covLoudBody),
		covExchange("bob", "GET", 200, "https://app.example.test/x", covLoudBody),
	})
	if e := verdicts(entries)[VerdictCredentialedCrossOrigin]; e.Method != "GET" || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageTargetKindDirect(t *testing.T) {
	httpsPage, _ := url.Parse("https://app.example.test/x")
	httpPage, _ := url.Parse("http://app.example.test/x")
	cases := []struct {
		page    *url.URL
		literal string
		want    string
	}{
		{httpsPage, "javascript:alert(1)", "script-scheme"},
		{httpsPage, " JavaScript:alert(1)", "script-scheme"},
		{httpsPage, "java\tscript:alert(1)", "script-scheme"},
		{httpsPage, "vbscript:x", "script-scheme"},
		{httpsPage, "data:text/html,x", "data-scheme"},
		{httpsPage, "mailto:a@example.test", "other-scheme"},
		{httpsPage, "tel:+123", "other-scheme"},
		{httpsPage, "http://app.example.test/y", "http-downgrade"},
		{httpsPage, "http://other.example.test/y", "http-downgrade"},
		{httpsPage, "//other.example.test/y", "cross-origin"},
		{httpsPage, "https://other.example.test/y", "cross-origin"},
		{httpsPage, "https://app.example.test:8443/y", "cross-origin"},
		{httpsPage, "/y", "same-origin"},
		{httpsPage, "relative", "same-origin"},
		{httpsPage, "#frag", "same-origin"},
		{httpsPage, "?q=1", "same-origin"},
		{httpsPage, "", "same-origin"},
		{httpsPage, "https://app.example.test:443/y", "same-origin"},
		{httpsPage, "https://APP.EXAMPLE.TEST/y", "same-origin"},
		{httpPage, "http://app.example.test:80/y", "same-origin"},
		{httpPage, "http://other.example.test/y", "cross-origin"},
		{httpPage, "https://app.example.test/y", "cross-origin"},
		{httpsPage, "://bad", "unparseable"},
		{httpsPage, "http://exa mple.test/y", "unparseable"},
	}
	for _, tc := range cases {
		if got := targetKind(tc.page, tc.literal); got != tc.want {
			t.Fatalf("targetKind(%q) = %q, want %q", tc.literal, got, tc.want)
		}
	}
	u, _ := url.Parse("https://app.example.test:443/x")
	if got := originHost(u); got != "app.example.test" {
		t.Fatalf("originHost = %q", got)
	}
	u, _ = url.Parse("https://app.example.test:8443/x")
	if got := originHost(u); got != "app.example.test:8443" {
		t.Fatalf("originHost = %q", got)
	}
}

func TestCoverageParseLiteralDirect(t *testing.T) {
	okCases := map[string]string{
		`'a'`: "a", `"a"`: "a", "`a`": "a",
		`  'x' rest`: "x", `'a\'b'`: "a'b",
		`'a\\b'`: `a\b`, `'a\nb'`: "a\nb",
		`'a\rb'`: "a\rb", `'a\tb'`: "a\tb",
		`'https:\/\/app.example.test'`: "https://app.example.test",
		`''`:                           "",
	}
	for in, want := range okCases {
		got, _, ok := parseLiteral(in, 0)
		if !ok || got != want {
			t.Fatalf("parseLiteral(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{
		"", "variable", "`a${x}`", "'unterminated",
		"'a\nb'", "'", "(", "123",
	} {
		if _, _, ok := parseLiteral(in, 0); ok {
			t.Fatalf("parseLiteral(%q) unexpectedly ok", in)
		}
	}
	if _, end, ok := parseLiteral(`'ab'cd`, 0); !ok || end != 4 {
		t.Fatalf("end = %d, ok = %v", end, ok)
	}
}

func TestCoverageCallWindowDirect(t *testing.T) {
	cases := map[string]string{
		"(a,(b),c) rest": "a,(b),c",
		"(')') x":        "')'",
		"(abc":           "abc",
		"()":             "",
	}
	for in, want := range cases {
		if got := callWindow(in, 0); got != want {
			t.Fatalf("callWindow(%q) = %q, want %q", in, got, want)
		}
	}
	if got := callWindow("", 0); got != "" {
		t.Fatalf("callWindow empty = %q", got)
	}
	big := "(" + strings.Repeat("a", 3000)
	if got := callWindow(big, 0); len(got) != maxCallScan {
		t.Fatalf("callWindow cap len = %d", len(got))
	}
	// A dynamic template does not hang or panic the scan.
	_ = callWindow("(`a${x}`)", 0)
}

func TestCoverageTemplateOfEdges(t *testing.T) {
	cases := map[string]string{
		"":                                           "/",
		"https://app.example.test":                   "/",
		"https://app.example.test/":                  "/",
		"://bad-url":                                 "/",
		"https://app.example.test/x":                 "/x",
		"https://app.example.test/x?q=/y":            "/x",
		"https://app.example.test//x//":              "/x",
		"https://app.example.test/x;jsessionid=abc":  "/x",
		"https://app.example.test/;jsessionid=abc/x": "/x",
		"https://app.example.test/;jsessionid=abc":   "/",
		"https://app.example.test/users/42/x":        "/users/{id}/x",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/x": "/users/{id}/x",
		"https://app.example.test/users/507f1f77bcf86cd799439011/x":             "/users/{id}/x",
		"https://app.example.test/users/gggggggggggggggggggggggg/x":             "/users/gggggggggggggggggggggggg/x",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
	if isIDShaped("") || isIDShaped("12a") || !isIDShaped("0") ||
		isIDShaped("550e8400xe29b-41d4-a716-446655440000") ||
		isIDShaped("507f1f77bcf86cd79943901g") ||
		isIDShaped("507f1f77bcf86cd79943901") {
		t.Fatalf("isIDShaped edge mismatch")
	}
	if isAllDigits("") || !isAllDigits("007") || isAllDigits("07a") {
		t.Fatalf("isAllDigits edge mismatch")
	}
}

func TestCoverageSortVerdictTiebreak(t *testing.T) {
	// Two entries, same loudness, method and template:
	// verdict name decides the order.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/x", `<script>new EventSource("http://app.example.test/stream", {withCredentials: true})</script>`),
	})
	if len(entries) != 2 || entries[0].Verdict != VerdictCredentialedCrossOrigin ||
		entries[1].Verdict != VerdictHTTPDowngrade {
		t.Fatalf("entries = %+v", entries)
	}
}
