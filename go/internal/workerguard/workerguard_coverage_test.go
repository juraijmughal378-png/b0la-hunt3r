package workerguard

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

const covWorker = `<script>new Worker("http://app.example.test/w.js");</script>`

func TestCoverageStatusFilterBoundaries(t *testing.T) {
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"https://app.example.test/app", covWorker))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, "https://app.example.test/app", covWorker),
		covExchange("alice", "GET", 201, "https://app.example.test/app", covWorker),
		covExchange("alice", "GET", 201, "https://app.example.test/app", covWorker),
	})
	e := verdicts(entries)[VerdictHTTPScript]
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
		"empty body":   {page("https://app.example.test/app", "")},
		"no worker":    {page("https://app.example.test/app", `<p>Worker</p>`)},
		"lowercase":    {page("https://app.example.test/app", `<script>new worker("/w.js")</script>`)},
		"empty script": {page("https://app.example.test/app", `<script>new Worker("")</script>`)},
		"ftp script":   {page("https://app.example.test/app", `<script>new Worker("ftp://app.example.test/w.js")</script>`)},
		"relative URL": {page("/app", covWorker)},
		"hostless URL": {page("app", covWorker)},
		"bad URL":      {page("https://exa mple.test/app", covWorker)},
		"control URL":  {page("https://app.example.test/ap\x7fp", covWorker)},
		"bad script":   {page("https://app.example.test/app", `<script>new Worker("http://exa mple.test/w.js")</script>`)},
	}
	for name, exchanges := range cases {
		if entries := Analyze(exchanges); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}

func TestCoverageOversizeBodyTruncation(t *testing.T) {
	late := strings.Repeat("x", maxBodyScan) + covWorker
	if entries := Analyze([]models.Exchange{
		page("https://app.example.test/app", late),
	}); len(entries) != 0 {
		t.Fatalf("late worker entries = %+v", entries)
	}
	body := covWorker + strings.Repeat("x", maxBodyScan) + covWorker
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app", body),
	})
	if e := verdicts(entries)[VerdictHTTPScript]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageLoopbackHTTPQuiet(t *testing.T) {
	for _, raw := range []string{
		"http://localhost:8080/app", "http://127.0.0.1/app",
		"http://dev.localhost/app", "http://[::1]/app",
	} {
		entries := Analyze([]models.Exchange{
			page(raw, `<script>new Worker("/w.js");</script>`),
		})
		if len(entries) != 1 ||
			entries[0].Verdict != VerdictSameOriginScript || entries[0].Loud {
			t.Fatalf("%s: entries = %+v", raw, entries)
		}
	}
	if isLoopback("example.test") || isLoopback("") ||
		!isLoopback("LOCALHOST") {
		t.Fatalf("isLoopback edge mismatch")
	}
}

func TestCoverageProtocolRelativeAndCase(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<script>new Worker("//cdn.other.test/w.js");`+
				`new Worker("BLOB:xyz");new Worker("Data:text/javascript,x");</script>`),
	})
	by := verdicts(entries)
	if !by[VerdictCrossOriginScript].Loud ||
		by[VerdictInlineScript].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortLoudFirstMethodVerdict(t *testing.T) {
	entries := Analyze([]models.Exchange{
		covExchange("alice", "POST", 200, "https://app.example.test/app",
			`<script>new Worker("/w.js");</script>`),
		covExchange("alice", "GET", 200, "https://app.example.test/zeta",
			`<script>new Worker("http://cdn.other.test/w.js");</script>`),
		covExchange("alice", "GET", 200, "https://app.example.test/app",
			`<script>new Worker("/w.js");</script>`),
	})
	// Loud first (cross before http by verdict name), then
	// quiet by method.
	if len(entries) != 4 ||
		entries[0].Verdict != VerdictCrossOriginScript ||
		entries[1].Verdict != VerdictHTTPScript ||
		entries[2].Method != "GET" || entries[3].Method != "POST" {
		t.Fatalf("entries = %+v", entries)
	}
	// Method is trimmed/upper-cased before grouping.
	entries = Analyze([]models.Exchange{
		covExchange("alice", " get ", 200, "https://app.example.test/app",
			`<script>new Worker("/w.js");</script>`),
		covExchange("bob", "GET", 200, "https://app.example.test/app",
			`<script>new Worker("/w.js");</script>`),
	})
	if len(entries) != 1 || entries[0].Method != "GET" ||
		entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageTemplateOfEdges(t *testing.T) {
	cases := map[string]string{
		"":                                 "/",
		"https://app.example.test":         "/",
		"https://app.example.test/":        "/",
		"://bad-url":                       "/",
		"https://app.example.test/app":     "/app",
		"https://app.example.test/app?x=1": "/app",
		"https://app.example.test//app//":  "/app",
		"https://app.example.test/app;jsessionid=abc":                             "/app",
		"https://app.example.test/;jsessionid=abc/app":                            "/app",
		"https://app.example.test/;jsessionid=abc":                                "/",
		"https://app.example.test/users/42/app":                                   "/users/{id}/app",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/app": "/users/{id}/app",
		"https://app.example.test/users/507f1f77bcf86cd799439011/app":             "/users/{id}/app",
		"https://app.example.test/users/gggggggggggggggggggggggg/app":             "/users/gggggggggggggggggggggggg/app",
		"https://app.example.test/users/507f1f77bcf86cd79943901/app":              "/users/507f1f77bcf86cd79943901/app",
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
		"app":                                  false,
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
	base := Entry{Template: "/app", Method: "GET",
		Identities: []string{"alice", "bob"}, Hits: 3,
		Statuses: []int{200, 201}, Shapes: []string{"worker:http"}}
	wantSub := map[string]string{
		VerdictHTTPScript:        "http script URL",
		VerdictCrossOriginScript: "cross-origin script URL",
		VerdictInlineScript:      "inline blob:/data: code",
		VerdictSameOriginScript:  "same-origin Web Worker",
	}
	for verdict, sub := range wantSub {
		e := base
		e.Verdict = verdict
		d := e.Detail()
		for _, frag := range []string{"GET /app", "worker:http",
			"3 hit(s)", "alice, bob", "[200 201]", sub} {
			if !strings.Contains(d, frag) {
				t.Fatalf("%s detail %q missing %q", verdict, d, frag)
			}
		}
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "same-origin Web Worker") ||
		!strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %q", d)
	}
	if firstGroup([]string{"", ""}) != "" ||
		firstGroup([]string{"", "x"}) != "x" {
		t.Fatalf("firstGroup edge mismatch")
	}
}
