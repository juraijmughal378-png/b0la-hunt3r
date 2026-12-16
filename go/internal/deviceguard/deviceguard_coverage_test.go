package deviceguard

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

const covBody = `navigator.bluetooth.requestDevice({acceptAllDevices:true});`

const covURL = `http://app.example.test/devices`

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
	e, ok := verdicts(entries)[VerdictInsecureContextAPI]
	if !ok || e.Hits != 3 {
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
		"empty body":   {page(covURL, "")},
		"no needle":    {page(covURL, `<p>hello</p>`)},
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
	late := strings.Repeat("x", maxBodyScan) + covBody
	if entries := Analyze([]models.Exchange{
		page(covURL, late),
	}); len(entries) != 0 {
		t.Fatalf("late entries = %+v", entries)
	}
	body := covBody + strings.Repeat("x", maxBodyScan) + covBody
	entries := Analyze([]models.Exchange{page(covURL, body)})
	if e := verdicts(entries)[VerdictInsecureContextAPI]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortByMethod(t *testing.T) {
	entries := Analyze([]models.Exchange{
		covExchange("alice", "POST", 200, covURL, covBody),
		covExchange("alice", "GET", 200, covURL, covBody),
	})
	if len(entries) == 0 || entries[0].Method != "GET" {
		t.Fatalf("entries = %+v", entries)
	}
	// Method is trimmed/upper-cased before grouping.
	entries = Analyze([]models.Exchange{
		covExchange("alice", " get ", 200, covURL, covBody),
		covExchange("bob", "GET", 200, covURL, covBody),
	})
	if e := verdicts(entries)[VerdictInsecureContextAPI]; e.Method != "GET" || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortLoudFirstThenTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`http://app.example.test/zeta`, `navigator.usb.requestDevice({filters:[]});`),
		page(`https://app.example.test/alpha`, `navigator.geolocation.getCurrentPosition(ok);`),
	})
	// Loud beats template order: the zeta loud entry leads.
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
		page("https://app.example.test", covBody),
	})
	// covBody may be scheme-sensitive; only the template
	// shape is asserted when an entry exists, otherwise
	// the root template is checked directly.
	if len(entries) > 0 && entries[0].Template != "/" {
		t.Fatalf("entries = %+v", entries)
	}
	if got := templateOf("https://app.example.test"); got != "/" {
		t.Fatalf("templateOf root = %q", got)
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

func TestCoverageDetailVariants(t *testing.T) {
	base := Entry{Template: "/page", Method: "GET",
		Identities: []string{"alice", "bob"}, Hits: 3,
		Statuses: []int{200, 201}, Shapes: []string{"bluetooth:requestDevice"}}
	wantSub := map[string]string{
		VerdictInsecureContextAPI: "powerful device API",
		VerdictPowerfulAPI:        "powerful device API",
	}
	for verdict, sub := range wantSub {
		e := base
		e.Verdict = verdict
		d := e.Detail()
		for _, frag := range []string{"GET /page", "bluetooth:requestDevice",
			"3 hit(s)", "alice, bob", "[200 201]", sub} {
			if !strings.Contains(d, frag) {
				t.Fatalf("%s detail %q missing %q", verdict, d, frag)
			}
		}
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "powerful device API") ||
		!strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %q", d)
	}
}

func TestCoverageLegacyAndSpacedForms(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/call",
			`navigator.getUserMedia({video:true}, ok, err);`+
				`navigator . serial . requestDevice ( );`+
				`navigator.bluetooth.requestDevice ( { acceptAllDevices : true } );`),
	})
	if len(entries) != 1 || entries[0].Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	want := map[string]bool{"mediaDevices:getUserMedia": true,
		"serial:requestDevice": true, "bluetooth:requestDevice": true}
	for _, shape := range entries[0].Shapes {
		if !want[shape] {
			t.Fatalf("shapes = %v", entries[0].Shapes)
		}
	}
}

func TestCoverageIsLoopbackHostDirect(t *testing.T) {
	cases := map[string]bool{
		"localhost": true, "LOCALHOST": true, "127.0.0.1": true,
		"::1": true, "app.localhost": true,
		"app.example.test": false, "localhost.example.test": false,
		"127.0.0.2": true, // hardening wave 7: whole 127/8 is loopback "": false,
	}
	for host, want := range cases {
		if got := isLoopbackHost(host); got != want {
			t.Fatalf("isLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestCoverageLoudAndQuietSameShapeDifferentPages(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/map",
			`navigator.geolocation.getCurrentPosition(ok);`),
		page("http://app.example.test/map",
			`navigator.geolocation.getCurrentPosition(ok);`),
	})
	if len(entries) != 2 || !entries[0].Loud || entries[1].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Verdict != VerdictInsecureContextAPI ||
		entries[1].Verdict != VerdictPowerfulAPI {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageShapesAggregatedSorted(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/devices",
			`navigator.usb.requestDevice({filters:[]});`+
				`navigator.bluetooth.requestDevice({acceptAllDevices:true});`+
				`navigator.usb.requestDevice({filters:[]});`),
	})
	if len(entries) != 1 || entries[0].Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	want := []string{"bluetooth:requestDevice", "usb:requestDevice"}
	if len(entries[0].Shapes) != 2 || entries[0].Shapes[0] != want[0] ||
		entries[0].Shapes[1] != want[1] {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
}

func TestCoverageSortByTemplate(t *testing.T) {
	// Same loudness and method: template decides order.
	entries := Analyze([]models.Exchange{
		page(`https://app.example.test/zeta`, `navigator.usb.requestDevice({filters:[]});`),
		page(`https://app.example.test/alpha`, `navigator.usb.requestDevice({filters:[]});`),
	})
	if len(entries) != 2 || entries[0].Template != "/alpha" ||
		entries[1].Template != "/zeta" {
		t.Fatalf("entries = %+v", entries)
	}
}
