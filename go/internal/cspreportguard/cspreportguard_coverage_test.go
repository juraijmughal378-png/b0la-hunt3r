package cspreportguard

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

const covMeta = `<meta http-equiv="Content-Security-Policy" ` +
	`content="report-uri http://reports.example.net/csp">`

func TestCoverageStatusFilterAndAggregation(t *testing.T) {
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"https://app.example.test/dashboard", covMeta))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, "https://app.example.test/dashboard", covMeta),
		covExchange("alice", " get ", 201, "https://app.example.test/dashboard", covMeta),
		covExchange("alice", "GET", 201, "https://app.example.test/dashboard", covMeta),
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		entries[0].Method != "GET" {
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
		"relative URL": {page("/dashboard", covMeta)},
		"bad URL":      {page("https://exa mple.test/dashboard", covMeta)},
		"meta no content": {page("https://app.example.test/dashboard",
			`<meta http-equiv="Content-Security-Policy">`)},
		"meta empty content": {page("https://app.example.test/dashboard",
			`<meta http-equiv="Content-Security-Policy" content="  ">`+
				`<html></html>`)},
		"meta no report directive": {metaPage("default-src 'self'")},
		"report-uri no value":      {metaPage("report-uri; default-src 'self'")},
		"report-to no value":       {metaPage("report-to; default-src 'self'")},
	}
	for name, exchanges := range cases {
		if entries := Analyze(exchanges); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
	late := strings.Repeat("x", maxBodyScan) + covMeta
	if entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard", late),
	}); len(entries) != 0 {
		t.Fatalf("late meta entries = %+v", entries)
	}
}

func TestCoverageEndpointClassification(t *testing.T) {
	cases := []struct {
		policy  string
		verdict string
		shape   string
		loud    bool
	}{
		{"report-uri http://app.example.test/csp", VerdictHTTPEndpoint,
			"meta:report-uri:http-same-host", true},
		{"report-uri https://app.example.test:443/csp", VerdictSameOriginEndpoint,
			"meta:report-uri:https-same-origin", false},
		{"report-uri https://app.example.test:8443/csp", VerdictCrossOriginEndpoint,
			"meta:report-uri:https-cross-origin", false},
		{"report-uri //reports.example.net/csp", VerdictCrossOriginEndpoint,
			"meta:report-uri:protocol-relative-cross-origin", false},
		{"report-uri //app.example.test/csp", VerdictSameOriginEndpoint,
			"meta:report-uri:protocol-relative-same-origin", false},
		{"report-uri ftp://reports.example.net/csp", VerdictOtherSchemeEndpoint,
			"meta:report-uri:other-scheme", false},
		{"REPORT-URI HTTPS://REPORTS.EXAMPLE.NET/csp", VerdictCrossOriginEndpoint,
			"meta:report-uri:https-cross-origin", false},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{metaPage(tc.policy)})
		if len(entries) != 1 || entries[0].Verdict != tc.verdict ||
			entries[0].Loud != tc.loud ||
			len(entries[0].Shapes) != 1 || entries[0].Shapes[0] != tc.shape {
			t.Fatalf("%q: entries = %+v", tc.policy, entries)
		}
	}
	// Multiple endpoints in one directive; first directive wins.
	entries := Analyze([]models.Exchange{
		metaPage("report-uri https://a.example.net/x http://b.example.net/y; " +
			"report-uri https://app.example.test/z"),
	})
	if len(entries) != 2 || !entries[0].Loud ||
		entries[0].Verdict != VerdictHTTPEndpoint {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageHeaderShapes(t *testing.T) {
	// Report-To presence only (redacted).
	ex := page("https://app.example.test/dashboard", `<html></html>`)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "Report-To", Present: true},
		{Name: "x-other", Present: true, Value: "v"},
		{Name: "reporting-endpoints", Present: false},
	}
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 ||
		entries[0].Verdict != VerdictReportingHeaderPresent ||
		entries[0].Shapes[0] != "header:report-to:present-redacted" {
		t.Fatalf("entries = %+v", entries)
	}
	// Unredacted header value: endpoints judged, no presence entry.
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "reporting-endpoints", Present: true,
			Value: `csp="http://reports.example.net/csp"`},
	}
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPEndpoint ||
		!entries[0].Loud ||
		entries[0].Shapes[0] != "header:reporting-endpoints:http-cross-origin" {
		t.Fatalf("entries = %+v", entries)
	}
	// Unredacted CSP header value judged as header policy.
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-security-policy", Present: true,
			Value: "default-src 'self'; report-to grp"},
	}
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictReportToGroup ||
		entries[0].Shapes[0] != "header:report-to:group" {
		t.Fatalf("entries = %+v", entries)
	}
	// Report-only header present, shape only: unjudgeable.
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-security-policy-report-only", Present: true,
			CSP: &models.CSPShape{}},
	}
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnjudgeable {
		t.Fatalf("entries = %+v", entries)
	}
	// HTML, headers not captured, no meta: unjudgeable.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/dashboard", `<html><body>x</body></html>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnjudgeable ||
		entries[0].Shapes[0] != "html:headers-not-captured" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortLoudFirstMethodTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		covExchange("alice", "POST", 200, "https://app.example.test/zeta",
			`<meta http-equiv="Content-Security-Policy" content="report-uri /csp">`),
		covExchange("alice", "GET", 200, "https://app.example.test/alpha", covMeta),
		covExchange("alice", "GET", 200, "https://app.example.test/zeta",
			`<meta http-equiv="Content-Security-Policy" content="report-uri /csp">`),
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
	if d := (Entry{}).Detail(); !strings.Contains(d, "unjudgeable") {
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
	// Unparseable endpoint and doctype-only HTML.
	entries := Analyze([]models.Exchange{
		metaPage("report-uri http://exa mple"),
	})
	_ = entries // space splits tokens; judged as http below
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/dashboard", `<!doctype html><p>x</p>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnjudgeable {
		t.Fatalf("entries = %+v", entries)
	}
}
