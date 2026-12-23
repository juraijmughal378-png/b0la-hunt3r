package cspreportguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 53 adversarial hardening. Verdict/shape expectations
// use string literals where the spelling is new, so the
// tests compile (and fail on assertions) against the
// pre-fix code.

func w53HTMLPage(body string) models.Exchange {
	ex := page("https://app.example.test/dashboard", body)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html; charset=utf-8"},
	}
	return ex
}

const w53MetaHTTP = `<meta http-equiv="Content-Security-Policy" ` +
	`content="report-uri http://reports.example.net/csp">`

// Inert/non-executable meta spellings enforce nothing: a
// commented-out, raw-text, template, foreign-content or
// quoted-attribute meta, data-* attribute lookalikes, a
// duplicate http-equiv whose first value is not CSP, a
// meta report-only policy (browsers ignore it in meta),
// lookalike directive names, and meta markup served as
// JSON must not invent a loud http endpoint.
func TestWave53InertMetaShapesQuiet(t *testing.T) {
	bodies := map[string]string{
		"comment":              `<!-- ` + w53MetaHTTP + ` -->`,
		"script":               `<script>var s = '` + w53MetaHTTP + `';</script>`,
		"style":                `<style>/* ` + w53MetaHTTP + ` */</style>`,
		"textarea":             `<textarea>` + w53MetaHTTP + `</textarea>`,
		"title":                `<title>` + w53MetaHTTP + `</title>`,
		"noscript":             `<noscript>` + w53MetaHTTP + `</noscript>`,
		"template":             `<template>` + w53MetaHTTP + `</template>`,
		"svg foreign":          `<svg>` + w53MetaHTTP + `</svg>`,
		"quoted attr":          `<div title='` + w53MetaHTTP + `'></div>`,
		"data-equiv":           `<meta data-http-equiv="Content-Security-Policy" content="report-uri http://reports.example.net/csp">`,
		"data-content":         `<meta http-equiv="Content-Security-Policy" data-content="report-uri http://reports.example.net/csp" content="default-src 'self'">`,
		"dup equiv 1st":        `<meta http-equiv="refresh" http-equiv="Content-Security-Policy" content="report-uri http://reports.example.net/csp">`,
		"meta ro":              `<meta http-equiv="Content-Security-Policy-Report-Only" content="report-uri http://reports.example.net/csp">`,
		"directive lookalikes": `<meta http-equiv="Content-Security-Policy" content="report-uri-foo http://reports.example.net/csp; x-report-uri http://reports.example.net/csp">`,
		"directive as value":   `<meta http-equiv="Content-Security-Policy" content="default-src report-uri http://reports.example.net/csp">`,
	}
	for name, body := range bodies {
		if entries := Analyze([]models.Exchange{w53HTMLPage(body)}); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v, want none", name, entries)
		}
	}
	// Meta markup in a JSON body is data, not a policy.
	ex := page("https://app.example.test/dashboard", w53MetaHTTP)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "application/json"},
	}
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("json body: entries = %+v, want none", entries)
	}
	// Content-Type essence decides: a parameter mentioning
	// text/html, or text/htmlx, is not an HTML page.
	for _, ct := range []string{"application/json; note=text/html", "text/htmlx"} {
		ex.ResponseHeaders[0].Value = ct
		if isHTML(ex, "<html></html>") {
			t.Fatalf("isHTML(%q) = true, want false", ct)
		}
	}
}

// Qualified/escape spellings of a real meta policy count:
// entity-encoded attribute values, unquoted http-equiv,
// content before http-equiv, a ">" inside a quoted
// attribute, whitespace around "=", solidus recovery,
// and first-duplicate-attribute wins.
func TestWave53QualifiedMetaSpellingsCount(t *testing.T) {
	bodies := map[string]string{
		"entity equiv+content": `<meta http-equiv="content-security&#45;policy" content="report-uri http&#58;//reports.example.net/csp">`,
		"unquoted equiv":       `<meta http-equiv=content-security-policy content='report-uri http://reports.example.net/csp'>`,
		"content first":        `<meta content="report-uri http://reports.example.net/csp" http-equiv="Content-Security-Policy">`,
		"gt in quoted attr":    `<meta http-equiv="Content-Security-Policy" data-x="a>b" content="report-uri http://reports.example.net/csp">`,
		"space around eq":      "<meta\n http-equiv = \"Content-Security-Policy\"\n content = \"report-uri http://reports.example.net/csp\">",
		"solidus recovery":     `<meta/http-equiv="Content-Security-Policy" content="report-uri http://reports.example.net/csp">`,
		"dup content first":    `<meta http-equiv="Content-Security-Policy" content="report-uri http://reports.example.net/csp" content="default-src 'self'">`,
		"dup equiv first csp":  `<meta http-equiv="Content-Security-Policy" http-equiv="refresh" content="report-uri http://reports.example.net/csp">`,
		"upper meta":           `<META HTTP-EQUIV="CONTENT-SECURITY-POLICY" CONTENT="report-uri http://reports.example.net/csp">`,
	}
	for name, body := range bodies {
		entries := Analyze([]models.Exchange{w53HTMLPage(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictHTTPEndpoint ||
			!entries[0].Loud {
			t.Fatalf("%s: entries = %+v, want one loud http", name, entries)
		}
	}
}

// Loopback http endpoints are not loud in any spelling
// browsers accept, while plaintext inherited from an http
// page (relative / protocol-relative report-uri) and
// backslash authority spellings resolve like a browser.
// Origin comparison folds port leading zeros, trailing
// root dot, percent-encoded host, IPv6/IPv4 alternate
// spellings; userinfo/subdomain lookalikes stay cross.
func TestWave53LoopbackQuietInheritedPlaintextLoud(t *testing.T) {
	for _, ep := range []string{
		"http://localhost/csp", "http://foo.localhost/csp",
		"http://localhost./csp", "http://127.0.0.1/csp",
		"http://127.1/csp", "http://0177.0.0.1/csp",
		"http://0x7f000001/csp", "http://2130706433/csp",
		"http://[::1]/csp", "http://[0:0:0:0:0:0:0:1]/csp",
	} {
		entries := Analyze([]models.Exchange{
			metaPage("report-uri " + ep),
		})
		if len(entries) != 1 ||
			entries[0].Verdict != "cspreport_http_loopback_endpoint" ||
			entries[0].Loud ||
			len(entries[0].Shapes) != 1 ||
			entries[0].Shapes[0] != "meta:report-uri:http-loopback" {
			t.Fatalf("%s: entries = %+v, want quiet loopback", ep, entries)
		}
	}
	// Private (non-loopback) http is still loud.
	entries := Analyze([]models.Exchange{
		metaPage("report-uri http://192.168.1.10/csp"),
	})
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("private http: entries = %+v, want loud", entries)
	}
	// Plaintext inherited from an http page.
	httpPage := func(policy string) models.Exchange {
		return page("http://app.example.test/dashboard",
			`<meta http-equiv="Content-Security-Policy" content="`+policy+`">`)
	}
	for policy, shape := range map[string]string{
		"report-uri /csp":                    "meta:report-uri:http-relative",
		"report-uri //reports.example.net/c": "meta:report-uri:protocol-relative-http-cross-origin",
		"report-uri //app.example.test/c":    "meta:report-uri:protocol-relative-http-same-host",
	} {
		entries := Analyze([]models.Exchange{httpPage(policy)})
		if len(entries) != 1 || entries[0].Verdict != VerdictHTTPEndpoint ||
			!entries[0].Loud || len(entries[0].Shapes) != 1 ||
			entries[0].Shapes[0] != shape {
			t.Fatalf("%q on http page: entries = %+v, want loud %s",
				policy, entries, shape)
		}
	}
	// Relative on an http loopback page stays quiet.
	entries = Analyze([]models.Exchange{
		page("http://localhost:3000/dashboard",
			`<meta http-equiv="Content-Security-Policy" content="report-uri /csp">`),
	})
	if len(entries) != 1 || entries[0].Loud ||
		entries[0].Verdict != "cspreport_http_loopback_endpoint" {
		t.Fatalf("loopback page relative: entries = %+v", entries)
	}
	// Backslash authority spellings resolve as slashes.
	for policy, verdict := range map[string]string{
		`report-uri \\reports.example.net\csp`:      VerdictCrossOriginEndpoint,
		`report-uri http:\\reports.example.net\csp`: VerdictHTTPEndpoint,
		`report-uri https:\\app.example.test\csp`:   VerdictSameOriginEndpoint,
	} {
		entries := Analyze([]models.Exchange{metaPage(policy)})
		if len(entries) != 1 || entries[0].Verdict != verdict {
			t.Fatalf("%q: entries = %+v, want %s", policy, entries, verdict)
		}
	}
	// Origin spelling folding (same-origin, quiet).
	for _, ep := range []string{
		"https://app.example.test:0443/csp",
		"https://app.example.test./csp",
		"https://app%2eexample.test/csp",
		"https://evil@app.example.test/csp",
	} {
		entries := Analyze([]models.Exchange{metaPage("report-uri " + ep)})
		if len(entries) != 1 ||
			entries[0].Verdict != VerdictSameOriginEndpoint || entries[0].Loud {
			t.Fatalf("%s: entries = %+v, want same-origin", ep, entries)
		}
	}
	for pageURL, ep := range map[string]string{
		"https://[::1]/dashboard":     "https://[0:0:0:0:0:0:0:1]/csp",
		"https://127.0.0.1/dashboard": "https://127.1/csp",
	} {
		entries := Analyze([]models.Exchange{
			page(pageURL, `<meta http-equiv="Content-Security-Policy" content="report-uri `+ep+`">`),
		})
		if len(entries) != 1 ||
			entries[0].Verdict != VerdictSameOriginEndpoint {
			t.Fatalf("%s -> %s: entries = %+v, want same-origin",
				pageURL, ep, entries)
		}
	}
	// Lookalike hosts stay cross-origin.
	for _, ep := range []string{
		"https://app.example.test.evil.example/csp",
		"https://app.example.test@evil.example/csp",
		"https://app.example.test:8443/csp",
	} {
		entries := Analyze([]models.Exchange{metaPage("report-uri " + ep)})
		if len(entries) != 1 ||
			entries[0].Verdict != VerdictCrossOriginEndpoint {
			t.Fatalf("%s: entries = %+v, want cross-origin", ep, entries)
		}
	}
}

// Reporting-Endpoints / Report-To values are parsed as
// their real grammars (structured-fields dictionary /
// JSON), so relative and protocol-relative endpoints
// count, JSON escape spellings count, and URLs in
// parameters or non-url fields are lookalikes. A CSP
// header value with no report directive is known-quiet,
// a comma starts a second header policy, and invalid or
// quoted endpoint tokens are never loud.
func TestWave53ReportingHeaderEndpointParsing(t *testing.T) {
	header := func(name, value string) models.Exchange {
		ex := page("https://app.example.test/dashboard", `<html></html>`)
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: name, Present: true, Value: value},
		}
		return ex
	}
	cases := []struct {
		name, hdr, value, verdict, shape string
		loud                             bool
	}{
		{"sf relative", "reporting-endpoints", `csp="/csp-report"`,
			VerdictSameOriginEndpoint, "header:reporting-endpoints:relative", false},
		{"sf protocol-relative", "reporting-endpoints", `csp="//reports.example.net/csp"`,
			VerdictCrossOriginEndpoint, "header:reporting-endpoints:protocol-relative-cross-origin", false},
		{"sf param lookalike", "reporting-endpoints",
			`csp="https://reports.example.net/csp";note="http://lookalike.example/docs"`,
			VerdictCrossOriginEndpoint, "header:reporting-endpoints:https-cross-origin", false},
		{"sf padded name", " Reporting-Endpoints ", `csp="http://reports.example.net/csp"`,
			VerdictHTTPEndpoint, "header:reporting-endpoints:http-cross-origin", true},
		{"report-to json escape", "report-to",
			`{"group":"g","endpoints":[{"url":"http:\/\/reports.example.net\/csp"}]}`,
			VerdictHTTPEndpoint, "header:report-to:http-cross-origin", true},
		{"report-to json unicode escape", "report-to",
			`{"group":"g","endpoints":[{"url":"http\u003a//reports.example.net/csp"}]}`,
			VerdictHTTPEndpoint, "header:report-to:http-cross-origin", true},
		{"report-to group lookalike", "report-to",
			`{"group":"http://lookalike.example/","endpoints":[{"url":"https://reports.example.net/csp"}]}`,
			VerdictCrossOriginEndpoint, "header:report-to:https-cross-origin", false},
		{"report-to relative", "report-to",
			`{"group":"g","endpoints":[{"url":"/csp-report"}]}`,
			VerdictSameOriginEndpoint, "header:report-to:relative", false},
		{"csp comma second policy", "content-security-policy",
			`default-src 'self', report-uri http://reports.example.net/csp`,
			VerdictHTTPEndpoint, "header:report-uri:http-cross-origin", true},
		{"sf empty value", "reporting-endpoints", `csp=""`,
			VerdictReportingHeaderPresent, "header:reporting-endpoints:present-no-endpoint", false},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{header(tc.hdr, tc.value)})
		if len(entries) != 1 || entries[0].Verdict != tc.verdict ||
			entries[0].Loud != tc.loud || len(entries[0].Shapes) != 1 ||
			entries[0].Shapes[0] != tc.shape {
			t.Fatalf("%s: entries = %+v, want %s %s loud=%v",
				tc.name, entries, tc.verdict, tc.shape, tc.loud)
		}
	}
	// Unredacted CSP header with no report directive is
	// known, not unjudgeable.
	if entries := Analyze([]models.Exchange{
		header("content-security-policy", "default-src 'self'"),
	}); len(entries) != 0 {
		t.Fatalf("csp header no report: entries = %+v, want none", entries)
	}
	// Quoted / invalid endpoint tokens are never loud.
	for _, policy := range []string{
		"report-uri 'http://reports.example.net/csp'",
		"report-uri http://",
		"report-uri https://app.example.test:99999/csp",
	} {
		entries := Analyze([]models.Exchange{metaPage(policy)})
		if len(entries) != 1 || entries[0].Loud ||
			entries[0].Verdict != VerdictOtherSchemeEndpoint {
			t.Fatalf("%q: entries = %+v, want quiet other-scheme",
				policy, entries)
		}
	}
}

// Identity/method padding and control bytes aggregate
// instead of splitting entries or injecting Detail lines;
// hits count exchanges, not endpoint spellings; decoded
// control bytes and token-shaped path segments never
// reach the template, and endpoint/group secrets never
// reach Detail or Shapes.
func TestWave53AggregationIdentityMethodTemplate(t *testing.T) {
	mk := func(identity, method, url string) models.Exchange {
		return models.Exchange{IdentityLabel: identity, Method: method,
			Status: 200, URL: url, ResponseBody: w53MetaHTTP}
	}
	entries := Analyze([]models.Exchange{
		mk(" alice ", " get ", "https://app.example.test/dashboard"),
		mk("alice", "G\x00ET", "https://app.example.test/dashboard"),
		mk("", "GET", "https://app.example.test/dashboard"),
		mk("   ", "GET", "https://app.example.test/dashboard"),
	})
	if len(entries) != 1 || entries[0].Hits != 4 ||
		entries[0].Method != "GET" ||
		len(entries[0].Identities) != 1 ||
		entries[0].Identities[0] != "alice" {
		t.Fatalf("padding aggregation: entries = %+v", entries)
	}
	// Newline-bearing identity/method cannot inject a line.
	entries = Analyze([]models.Exchange{
		mk("alice\nFAKE-LOUD", "GET\r\nFAKE", "https://app.example.test/dashboard"),
	})
	if len(entries) != 1 || strings.Contains(entries[0].Detail(), "\n") ||
		strings.Contains(entries[0].Method, "\n") {
		t.Fatalf("line injection: entries = %+v detail %q",
			entries, entries[0].Detail())
	}
	// One exchange naming the same verdict in meta and
	// header is one hit carrying both shapes.
	ex := page("https://app.example.test/dashboard", w53MetaHTTP)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-security-policy", Present: true,
			Value: "report-uri http://reports.example.net/csp"},
	}
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Hits != 1 ||
		len(entries[0].Shapes) != 2 {
		t.Fatalf("hits per exchange: entries = %+v", entries)
	}
	// Decoded %0A in the path cannot inject a Detail line:
	// the control-bearing segment folds to {redacted}
	// (models template contract, 2026-12-22) and the
	// attacker text after it never reaches the output.
	entries = Analyze([]models.Exchange{
		mk("alice", "GET", "https://app.example.test/dash%0aFAKE/dashboard"),
	})
	if len(entries) != 1 || strings.Contains(entries[0].Template, "\n") ||
		strings.Contains(entries[0].Detail(), "\n") ||
		strings.Contains(entries[0].Detail(), "FAKE") ||
		entries[0].Template != "/{redacted}/dashboard" {
		t.Fatalf("template injection: entries = %+v", entries)
	}
	// Token-shaped path segment and endpoint/group secrets
	// never appear in output.
	secret := "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8"
	entries = Analyze([]models.Exchange{
		mk("alice", "GET", "https://app.example.test/reset/"+secret),
		metaPage("report-uri http://reports.example.net/csp?token=" + secret),
		metaPage("report-to " + secret),
	})
	for _, e := range entries {
		if strings.Contains(e.Template, secret) ||
			strings.Contains(e.Detail(), secret) ||
			strings.Contains(strings.Join(e.Shapes, ","), secret) {
			t.Fatalf("secret leaked: entry = %+v detail %q", e, e.Detail())
		}
	}
}
