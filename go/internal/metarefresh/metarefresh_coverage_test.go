package metarefresh

import (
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

const covLoudBody = `<meta http-equiv="refresh" content="5; url=https://evil.example.test/land">`
const covQuietBody = `<meta http-equiv="refresh" content="5; url=/home">`
const covPage = "https://app.example.test/landing"

func TestCoverageStatusFilterBoundaries(t *testing.T) {
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			covPage, covLoudBody))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, covPage, covLoudBody),
		covExchange("alice", "GET", 201, covPage, covLoudBody),
		covExchange("alice", "GET", 201, covPage, covLoudBody),
	})
	e, ok := verdicts(entries)[VerdictCrossOriginTarget]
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
		"empty body":   {page(covPage, "")},
		"plain page":   {page(covPage, "<html><p>hi</p></html>")},
		"relative URL": {page("/page", covLoudBody)},
		"hostless URL": {page("page", covLoudBody)},
		"bad URL":      {page("https://exa mple.test/page", covLoudBody)},
		"control URL":  {page("https://app.example.test/pa\x7fge", covLoudBody)},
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
		page(covPage, late),
	}); len(entries) != 0 {
		t.Fatalf("late entries = %+v", entries)
	}
	body := covLoudBody + strings.Repeat("x", maxBodyScan) + covLoudBody
	entries := Analyze([]models.Exchange{page(covPage, body)})
	if e := verdicts(entries)[VerdictCrossOriginTarget]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortByMethod(t *testing.T) {
	entries := Analyze([]models.Exchange{
		covExchange("alice", "POST", 200, covPage, covQuietBody),
		covExchange("alice", "GET", 200, covPage, covQuietBody),
	})
	if len(entries) != 2 || entries[0].Method != "GET" ||
		entries[1].Method != "POST" {
		t.Fatalf("entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		covExchange("alice", " get ", 200, covPage, covQuietBody),
		covExchange("bob", "GET", 200, covPage, covQuietBody),
	})
	if len(entries) != 1 || entries[0].Method != "GET" ||
		entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortLoudFirstThenTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/zeta", covLoudBody),
		page("https://app.example.test/alpha", covQuietBody),
	})
	if len(entries) == 0 || !entries[0].Loud ||
		entries[0].Template != "/zeta" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries[1:] {
		if e.Loud && e.Template == "/alpha" {
			t.Fatalf("entries = %+v", entries)
		}
	}
}

func TestCoverageRootPageTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test", covLoudBody),
	})
	e := verdicts(entries)[VerdictCrossOriginTarget]
	if e.Template != "/" || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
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
		"https://app.example.test/users/507f1f77bcf86cd79943901/page":              "/users/507f1f77bcf86cd79943901/page",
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

func TestCoverageDetailVariants(t *testing.T) {
	for _, verdict := range []string{VerdictCrossOriginTarget, VerdictHTTPTarget, VerdictSameOriginTarget, VerdictZeroDelay, VerdictSelfRefresh} {
		e := Entry{Template: "/page", Method: "GET", Verdict: verdict,
			Identities: []string{"alice", "bob"}, Hits: 3,
			Statuses: []int{200, 201}, Shapes: []string{"shape:one"}}
		d := e.Detail()
		for _, frag := range []string{"GET /page", "shape:one",
			"3 hit(s)", "alice, bob", "[200 201]"} {
			if !strings.Contains(d, frag) {
				t.Fatalf("%s detail %q missing %q", verdict, d, frag)
			}
		}
		// Detail must never carry a full URL.
		if strings.Contains(d, "https://") || strings.Contains(d, "http://") {
			t.Fatalf("%s detail leaks URL: %s", verdict, d)
		}
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "same-origin meta refresh") ||
		!strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %q", d)
	}
}
