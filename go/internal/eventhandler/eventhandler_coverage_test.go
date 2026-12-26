package eventhandler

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

const covHandler = `<button onclick="eval(x)">go</button>`

func TestCoverageStatusFilterBoundaries(t *testing.T) {
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"https://app.example.test/home", covHandler))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, "https://app.example.test/home", covHandler),
		covExchange("alice", "GET", 201, "https://app.example.test/home", covHandler),
		covExchange("alice", "GET", 201, "https://app.example.test/home", covHandler),
	})
	e := verdicts(entries)[VerdictDangerousHandler]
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
		"empty body":   {page("https://app.example.test/home", "")},
		"no handlers":  {page("https://app.example.test/home", `<p>hello</p>`)},
		"unclosed tag": {page("https://app.example.test/home", `<button onclick="x()"`)},
		"relative URL": {page("/home", covHandler)},
		"hostless URL": {page("home", covHandler)},
		"bad URL":      {page("https://exa mple.test/home", covHandler)},
		"control URL":  {page("https://app.example.test/ho\x7fme", covHandler)},
	}
	for name, exchanges := range cases {
		if entries := Analyze(exchanges); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}

func TestCoverageOversizeBodyTruncation(t *testing.T) {
	late := strings.Repeat("x", maxBodyScan) + covHandler
	if entries := Analyze([]models.Exchange{
		page("https://app.example.test/home", late),
	}); len(entries) != 0 {
		t.Fatalf("late handler entries = %+v", entries)
	}
	body := covHandler + strings.Repeat("x", maxBodyScan) + covHandler
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home", body),
	})
	if e := verdicts(entries)[VerdictDangerousHandler]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageQuotingAndCaseVariants(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<BUTTON ONCLICK='save()'>a</BUTTON>`+
				`<button onclick=save()>b</button>`+
				`<body onload = "init()">c</body>`),
	})
	if len(entries) != 1 || entries[0].Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	want := "onclick:inline,onload:inline"
	if strings.Join(entries[0].Shapes, ",") != want {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
}

func TestCoverageDangerousSinkDirect(t *testing.T) {
	// Wave 35 pin change: "EVAL (x)" was "eval"; JavaScript
	// is case-sensitive, so EVAL is an ordinary call and
	// must stay quiet.
	cases := map[string]string{
		"eval(x)":                    "eval",
		"EVAL (x)":                   "",
		"document.write(x)":          "document-write",
		"document.writeln(x)":        "document-write",
		"location = x":               "location",
		"location.href=x":            "location",
		"window.location = x":        "location",
		"document.location.href = x": "location",
		"location.replace(x)":        "location",
		"location.assign(x)":         "location",
		"eval(document.write(x))":    "eval",
		"save()":                     "",
		"location.href == x":         "",
		"location.reload()":          "",
		"evaluate(x)":                "",
		"":                           "",
	}
	for body, want := range cases {
		if got := dangerousSink(body); got != want {
			t.Fatalf("dangerousSink(%q) = %q, want %q", body, got, want)
		}
	}
}

func TestCoverageSortLoudFirstMethod(t *testing.T) {
	entries := Analyze([]models.Exchange{
		covExchange("alice", "POST", 200, "https://app.example.test/home",
			`<button onclick="save()">x</button>`),
		covExchange("alice", "GET", 200, "https://app.example.test/zeta",
			covHandler),
		covExchange("alice", "GET", 200, "https://app.example.test/home",
			`<button onclick="save()">x</button>`),
	})
	if len(entries) != 3 || !entries[0].Loud ||
		entries[1].Method != "GET" || entries[2].Method != "POST" {
		t.Fatalf("entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		covExchange("alice", " get ", 200, "https://app.example.test/home",
			`<button onclick="save()">x</button>`),
		covExchange("bob", "GET", 200, "https://app.example.test/home",
			`<button onclick="save()">x</button>`),
	})
	if len(entries) != 1 || entries[0].Method != "GET" ||
		entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageTemplateOfEdges(t *testing.T) {
	cases := map[string]string{
		"":                                  "/",
		"https://app.example.test":          "/",
		"://bad-url":                        "/",
		"https://app.example.test/home":     "/home",
		"https://app.example.test/home?x=1": "/home",
		"https://app.example.test//home//":  "/home",
		"https://app.example.test/home;jsessionid=abc":                             "/home",
		"https://app.example.test/;jsessionid=abc/home":                            "/home",
		"https://app.example.test/;jsessionid=abc":                                 "/",
		"https://app.example.test/users/42/home":                                   "/users/{id}/home",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/home": "/users/{id}/home",
		"https://app.example.test/users/507f1f77bcf86cd799439011/home":             "/users/{id}/home",
		"https://app.example.test/users/gggggggggggggggggggggggg/home":             "/users/gggggggggggggggggggggggg/home",
		"https://app.example.test/users/507f1f77bcf86cd79943901/home":              "/users/{id}/home",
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
		"home":                                 false,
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
	base := Entry{Template: "/home", Method: "GET",
		Identities: []string{"alice", "bob"}, Hits: 3,
		Statuses: []int{200, 201}, Shapes: []string{"onclick:inline"}}
	wantSub := map[string]string{
		VerdictDangerousHandler: "reaching eval/document.write/location",
		VerdictInlineHandlers:   "CSP 'unsafe-inline' debt",
	}
	for verdict, sub := range wantSub {
		e := base
		e.Verdict = verdict
		d := e.Detail()
		for _, frag := range []string{"GET /home", "onclick:inline",
			"3 hit(s)", "alice, bob", "[200 201]", sub} {
			if !strings.Contains(d, frag) {
				t.Fatalf("%s detail %q missing %q", verdict, d, frag)
			}
		}
	}
	// Zero verdict is unrecognised: neutral wording, no
	// unsafe-inline claim (2026-12-26 honesty).
	if d := (Entry{}).Detail(); !strings.Contains(d, "verdict not recognised") ||
		!strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %q", d)
	}
}
