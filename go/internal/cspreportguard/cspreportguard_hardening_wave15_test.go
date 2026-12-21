package cspreportguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave15 hardening: cspguard scrubbing parity, anchored
// HTML sniff, abrupt comments, misnested inert
// contexts, browser page-URL/endpoint spellings, invalid
// endpoint hosts, and Reporting-Endpoints / Report-To
// grammar fidelity.

const w15MetaHTTP = `<meta http-equiv="Content-Security-Policy" ` +
	`content="report-uri http://reports.example.net/csp">`

func TestWave15IdentityMethodTemplateScrubbing(t *testing.T) {
	mk := func(id, method, rawURL string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method,
			Status: 200, URL: rawURL, ResponseBody: w15MetaHTTP}
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "GET", "https://app.example.test/dash"),
		mk("Alice", "ＧＥＴ", "https://app.example.test/dash"),
		mk("ａlice", "G\u200bET", "https://app.example.test/dash"),
		mk("sk-live-FAKEFAKEFAKE1234", "GET", "https://app.example.test/dash"),
		mk("gh"+"p_FAKEFAKEFAKEFAKE1234", "GET", "https://app.example.test/dash"),
		mk("alice@example.test", "GET", "https://app.example.test/dash"),
		mk(strings.Repeat("x", 500), "GET", "https://app.example.test/dash"),
		mk("alice", "Bearer sk-live-FAKEFAKEFAKE1234", "https://app.example.test/dash"),
		mk("alice", strings.Repeat("M", 500), "https://app.example.test/dash"),
	})
	byMethod := map[string]int{}
	for _, e := range entries {
		byMethod[e.Method] += e.Hits
		joined := strings.Join(e.Identities, ",") + e.Detail()
		for _, leak := range []string{"sk-live-FAKE", "ghp_FAKE",
			"alice@example.test", strings.Repeat("x", 200),
			strings.Repeat("M", 100)} {
			if strings.Contains(joined, leak) {
				t.Fatalf("leak %q in %+v detail %q", leak, e, e.Detail())
			}
		}
	}
	if byMethod["GET"] != 7 || byMethod["{redacted}"] != 2 {
		t.Fatalf("methods = %v entries %+v", byMethod, entries)
	}
	// alice (folded) + 2 distinct secrets + email + long.
	for _, e := range entries {
		if e.Method == "GET" && len(e.Identities) != 5 {
			t.Fatalf("identities = %q, want 5", e.Identities)
		}
	}
	// Template folding parity.
	uuid := "550e8400-e29b-41d4-a716-446655440000"
	for rawURL, want := range map[string]string{
		"https://app.example.test/password=FAKEsecretvalue": "/password={redacted}",
		"https://app.example.test/usr_41":                   "/usr_{id}",
		`https://app.example.test\admin\users`:              "/admin/users",
		"https://app.example.test/x=" + uuid:                "/x={id}",
		"https://app.example.test/orders/42:" + uuid:        "/orders/{id}:{id}",
		"https://app.example.test/en:us":                    "/en:us",
	} {
		entries := Analyze([]models.Exchange{
			mk("alice", "GET", rawURL)})
		if len(entries) != 1 || entries[0].Template != want {
			t.Fatalf("%s template = %+v, want %s", rawURL, entries, want)
		}
		if strings.Contains(entries[0].Detail(), "FAKE") ||
			strings.Contains(entries[0].Detail(), uuid) {
			t.Fatalf("%s detail leaks: %s", rawURL, entries[0].Detail())
		}
	}
	// Hand-built entry Detail is scrubbed, shapes included.
	e := Entry{Template: "/x/password=FAKEsecretvalue",
		Method:  "Bearer sk-live-FAKEFAKE1234",
		Verdict: VerdictHTTPEndpoint, Loud: true, Hits: 1,
		Identities: []string{"ghp_FAKEFAKE1234", "alice@example.test"},
		Shapes: []string{"meta:report-uri:http-cross-origin",
			"evil\nFAKE", "sk-live-FAKEFAKE1234"},
		Statuses: []int{200}}
	d := e.Detail()
	for _, leak := range []string{"FAKEsecretvalue", "sk-live-FAKE",
		"ghp_FAKE", "alice@example.test", "\n"} {
		if strings.Contains(d, leak) {
			t.Fatalf("hand-built detail leaks %q: %q", leak, d)
		}
	}
	if !strings.Contains(d, "meta:report-uri:http-cross-origin") {
		t.Fatalf("generated shape dropped from detail: %q", d)
	}
}

func TestWave15SniffAndContentTypeEssence(t *testing.T) {
	// Anchored sniff: "<html" inside data is not a page;
	// head/body fragments are.
	for body, want := range map[string]bool{
		`{"x":"<html"}`:                         false,
		`<htmlx>hi`:                             false,
		`junk <!doctype html>`:                  false,
		`<head><title>x</title>`:                true,
		`<body>hi`:                              true,
		"<?xml version=\"1.0\"?><!--c--><html>": true,
	} {
		ex := page("https://app.example.test/dash", body)
		entries := Analyze([]models.Exchange{ex})
		got := len(entries) == 1 &&
			entries[0].Verdict == VerdictUnjudgeable
		if got != want {
			t.Fatalf("sniff %q entries = %+v, want unjudgeable=%v",
				body, entries, want)
		}
	}
	// Unparseable essence does not suppress a meta policy;
	// a parseable non-HTML essence does.
	for ct, wantLoud := range map[string]bool{
		"; charset=utf-8":  true,
		"text / html":      true,
		"\ufefftext/html":  true,
		"application/json": false,
		"text/htmlx":       false,
	} {
		ex := page("https://app.example.test/dash", w15MetaHTTP)
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: ct}}
		entries := Analyze([]models.Exchange{ex})
		loud := len(entries) == 1 && entries[0].Loud
		if loud != wantLoud {
			t.Fatalf("ct %q entries = %+v, want loud=%v",
				ct, entries, wantLoud)
		}
	}
}

func TestWave15AbruptCommentAndMisnesting(t *testing.T) {
	for name, body := range map[string]string{
		"abrupt <!-->":  `<html><!-->` + w15MetaHTTP + `</html>`,
		"abrupt <!--->": `<html><!--->` + w15MetaHTTP + `</html>`,
		"bang close":    `<html><!-- x --!>` + w15MetaHTTP + `<!-- y --></html>`,
		"template>svg":  `<html><template><svg></template>` + w15MetaHTTP + `</html>`,
		"svg>math":      `<html><svg><math></svg>` + w15MetaHTTP + `</html>`,
	} {
		ex := page("https://app.example.test/dash", body)
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "text/html"}}
		entries := Analyze([]models.Exchange{ex})
		if len(entries) != 1 || !entries[0].Loud ||
			entries[0].Verdict != VerdictHTTPEndpoint {
			t.Fatalf("%s entries = %+v, want loud http", name, entries)
		}
	}
	// "</svg>" inside an SVG script is script text.
	ex := page("https://app.example.test/dash",
		`<html><svg><script></svg>`+w15MetaHTTP+`</script></svg></html>`)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html"}}
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("svg script text entries = %+v, want none", entries)
	}
}

func TestWave15PageAndEndpointSpellings(t *testing.T) {
	// Backslash / padded page URLs still judge.
	for _, rawURL := range []string{
		`https:\\app.example.test\dashboard`,
		" https://app.example.test/dashboard ",
		"\x01https://app.example.test/dashboard",
	} {
		entries := Analyze([]models.Exchange{page(rawURL, w15MetaHTTP)})
		if len(entries) != 1 || !entries[0].Loud ||
			entries[0].Template != "/dashboard" {
			t.Fatalf("page %q entries = %+v, want loud /dashboard",
				rawURL, entries)
		}
	}
	// A C0 byte glued to an endpoint is stripped by the
	// URL parser, not a relative path.
	for _, ep := range []string{
		"\x01http://reports.example.net/csp",
		"\x00http://reports.example.net/csp",
		"http://reports.example.net/csp\x1f",
	} {
		entries := Analyze([]models.Exchange{
			metaPage("report-uri " + ep)})
		if len(entries) != 1 || !entries[0].Loud {
			t.Fatalf("ep %q entries = %+v, want loud", ep, entries)
		}
	}
}

func TestWave15InvalidEndpointHostNeverLoud(t *testing.T) {
	for _, ep := range []string{
		"http://256.0.0.1/csp",
		"http://999.1/csp",
		"http://1.2.3.4.5/csp",
		"http://08.0.0.1/csp",
		"http://example..test/csp",
		"http://.example.test/csp",
		"http://reports.example.net:0/csp",
		"http://[v1.fe]/csp",
		"http://localhost../csp",
	} {
		entries := Analyze([]models.Exchange{
			metaPage("report-uri " + ep)})
		if len(entries) != 1 || entries[0].Loud ||
			entries[0].Verdict != VerdictOtherSchemeEndpoint ||
			entries[0].Shapes[0] != "meta:report-uri:unparseable" {
			t.Fatalf("ep %q entries = %+v, want quiet unparseable",
				ep, entries)
		}
	}
	// Valid alternate spellings still judge: loopback
	// quiet, public http loud, one root dot same-origin.
	for ep, verdict := range map[string]string{
		"http://0177.1/csp":                  VerdictHTTPLoopbackEndpoint,
		"http://127.0.0.1./csp":              VerdictHTTPLoopbackEndpoint,
		"http://192.168.1.10/csp":            VerdictHTTPEndpoint,
		"https://app.example.test./csp":      VerdictSameOriginEndpoint,
		"https://app.example.test../csp":     VerdictOtherSchemeEndpoint,
		"https://caf%C3%A9.example.test/csp": VerdictCrossOriginEndpoint,
	} {
		entries := Analyze([]models.Exchange{
			metaPage("report-uri " + ep)})
		if len(entries) != 1 || entries[0].Verdict != verdict {
			t.Fatalf("ep %q entries = %+v, want %s", ep, entries, verdict)
		}
	}
}

func TestWave15ReportingHeaderGrammar(t *testing.T) {
	header := func(name, value string) models.Exchange {
		ex := page("https://app.example.test/dashboard", `<html></html>`)
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: name, Present: true, Value: value}}
		return ex
	}
	cases := []struct {
		name, hdr, value, verdict string
		loud                      bool
	}{
		// Duplicate SF key: last member wins.
		{"sf dup last https", "reporting-endpoints",
			`csp="http://b.example/c", csp="https://a.example/c"`,
			VerdictCrossOriginEndpoint, false},
		{"sf dup last http", "reporting-endpoints",
			`csp="https://a.example/c", csp="http://b.example/c"`,
			VerdictHTTPEndpoint, true},
		// Non-string SF value is not an endpoint.
		{"sf token value", "reporting-endpoints",
			`csp=http://reports.example.net/csp`,
			VerdictReportingHeaderPresent, false},
		// Upper-case SF key fails the dictionary.
		{"sf upper key", "reporting-endpoints",
			`CSP="http://reports.example.net/csp"`,
			VerdictReportingHeaderPresent, false},
		// Unterminated SF string fails the dictionary.
		{"sf unterminated", "reporting-endpoints",
			`csp="http://reports.example.net/csp`,
			VerdictReportingHeaderPresent, false},
		// Nested Report-To endpoints are lookalikes.
		{"report-to nested", "report-to",
			`{"endpoints":[{"url":"https://a.example/c","endpoints":[{"url":"http://b.example/c"}]}]}`,
			VerdictCrossOriginEndpoint, false},
		{"report-to array of groups", "report-to",
			`[{"group":"g","endpoints":[{"url":"http://b.example/c"}]}]`,
			VerdictHTTPEndpoint, true},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{header(tc.hdr, tc.value)})
		if len(entries) != 1 || entries[0].Verdict != tc.verdict ||
			entries[0].Loud != tc.loud {
			t.Fatalf("%s entries = %+v, want %s loud=%v",
				tc.name, entries, tc.verdict, tc.loud)
		}
	}
}
