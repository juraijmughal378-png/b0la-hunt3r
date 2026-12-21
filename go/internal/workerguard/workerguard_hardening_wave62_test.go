package workerguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 62: executable-surface extraction (HTML),
// string/template/regex-quoted code, alias/bracket/concat
// spellings, loopback host spellings, aggregation padding
// and huge/malformed inputs. Loud shape throughout is an
// http cross-origin worker unless noted.

const w62Loud = `new Worker("http://cdn.other.test/w.js")`

// w62LoudSQ is the same shape single-quoted, for use inside
// double-quoted HTML attributes and JS strings.
const w62LoudSQ = `new Worker('http://cdn.other.test/w.js')`

// Worker text that never runs as served must not inventory:
// prose, raw-text/RCDATA, template/noscript content, non-JS
// script types, a src script's inert inline body, lookalike
// or closing-tag handler attributes, comments, and code
// quoted in a string, template or regex literal.
func TestWave62NonExecutableShapesQuiet(t *testing.T) {
	bodies := []string{
		`<p>Use ` + w62Loud + ` like this</p>`,
		`<template><script>` + w62Loud + `</script></template>`,
		`<template><div onclick="` + w62LoudSQ + `"></div></template>`,
		`<noscript><script>` + w62Loud + `</script></noscript>`,
		`<textarea><script>` + w62Loud + `</script></textarea>`,
		`<title>` + w62Loud + `</title>`,
		`<style>/* ` + w62Loud + ` */</style>`,
		`<script type="application/json">{"x":"` + w62LoudSQ + `"}</script>`,
		`<script type="text/plain">` + w62Loud + `</script>`,
		`<script type="importmap">{"imports":{}}</script><p>` + w62Loud + `</p>`,
		`<script src="/app.js">` + w62Loud + `</script>`,
		`<div onbanana="` + w62LoudSQ + `"></div>`,
		`<div once="` + w62LoudSQ + `"></div>`,
		`<div data-onclick="` + w62LoudSQ + `"></div>`,
		`<div title="` + w62LoudSQ + `"></div>`,
		`</div onclick="` + w62LoudSQ + `">`,
		`<!-- <script>` + w62Loud + `</script> -->`,
		`<iframe sandbox srcdoc="<script>` + w62LoudSQ + `</script>"></iframe>`,
		`<script>const s = "` + w62LoudSQ + `";</script>`,
		"<script>const s = `" + w62LoudSQ + "`;</script>",
		`<script>function f(){ return /` + w62Loud + `/; }</script>`,
		`<script>// ` + w62Loud + "\n/* " + w62Loud + ` */</script>`,
		`<script>const Worker = foo.Worker; ` + w62Loud + `</script>`,
		`<script>let W = Worker; W = foo; new W("http://cdn.other.test/w.js")</script>`,
		`<script>new W("http://cdn.other.test/w.js"); const W = Worker;</script>`,
		`<script type="text/plain" type="text/javascript">` + w62Loud + `</script>`,
		`<script>window = foo; new window.Worker("http://cdn.other.test/w.js")</script>`,
		`<script>new Worker(new URL("/w.js", dynamicBase))</script>`,
		`<script>const x = a / b; const s = "quoted";</script><p>` + w62Loud + `</p>`,
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", body),
		})
		if len(entries) != 0 {
			t.Errorf("body %q entries = %+v, want none", body, entries)
		}
	}
	// JSON and plain-text response bodies are data, not
	// code. (A body with no markup and no content type is
	// treated as a JS file, as in earlier waves.)
	ex := page("https://app.example.test/app", `{"x":"`+w62Loud+`"}`)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Type", Present: true, Value: "application/json"},
	}
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Errorf("json body entries = %+v, want none", entries)
	}
	ex = page("https://app.example.test/app", `Read about `+w62Loud+` here.`)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Type", Present: true, Value: "text/plain"},
	}
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Errorf("text body entries = %+v, want none", entries)
	}
}

// The same construction in a genuinely executable position
// still inventories, in qualified, bracket, escape, concat,
// parenthesised and alias spellings.
func TestWave62ExecutableSpellingsCount(t *testing.T) {
	bodies := []string{
		`<script>` + w62Loud + `</script>`,
		`<script>function f(){ return ` + w62Loud + `; }</script>`,
		`<script type="module">` + w62Loud + `</script>`,
		`<script type="text/javascript; charset=utf-8">` + w62Loud + `</script>`,
		`<button onclick="` + w62LoudSQ + `">go</button>`,
		`<a href="javascript:` + w62LoudSQ + `">go</a>`,
		`<script src="/app.js" onload="` + w62LoudSQ + `"></script>`,
		`<iframe srcdoc="<script>` + w62LoudSQ + `&lt;/script>"></iframe>`,
		`prose before <script>` + w62Loud + `</script>`,
		`<script>new window.Worker("http://cdn.other.test/w.js")</script>`,
		`<script>new globalThis["Worker"]("http://cdn.other.test/w.js")</script>`,
		"<script>new window[`Worker`](\"http://cdn.other.test/w.js\")</script>",
		`<script>new window["Work"+"er"]("http://cdn.other.test/w.js")</script>`,
		`<script>new window["Wor"+"ker"]("http://cdn.other.test/w.js")</script>`,
		`<script>new self?.SharedWorker("http://cdn.other.test/w.js")</script>`,
		`<script>new Work\u0065r("http://cdn.other.test/w.js")</script>`,
		`<script>new (Worker)("http://cdn.other.test/w.js")</script>`,
		`<script>new (window.Worker)("http://cdn.other.test/w.js")</script>`,
		`<script>new Worker(("http://cdn.other.test/w.js"))</script>`,
		`<script>new Worker("http://cdn.other" + ".test/w.js")</script>`,
		"<script>const s = `${new Worker(\"http://cdn.other.test/w.js\")}`;</script>",
		`<script>const W = Worker; new W("http://cdn.other.test/w.js")</script>`,
		`<script>const W = window.Worker; const V = W; new V("http://cdn.other.test/w.js")</script>`,
		`<script>const {Worker: W} = window; new W("http://cdn.other.test/w.js")</script>`,
		`<script>new Worker(new URL("http://cdn.other.test/w.js"))</script>`,
		`<script>new Worker(new URL("/w.js", "http://cdn.other.test"))</script>`,
		`<SCRIPT>` + w62Loud + `</SCRIPT>`,
		`<BUTTON ONCLICK="` + w62LoudSQ + `">go</BUTTON>`,
		"<script>const W = Worker\nnew W(\"http://cdn.other.test/w.js\")</script>",
		`<script>const x = a / b; ` + w62Loud + `</script>`,
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", body),
		})
		by := verdicts(entries)
		if !by[VerdictHTTPScript].Loud || !by[VerdictCrossOriginScript].Loud {
			t.Errorf("body %q entries = %+v, want http+cross loud", body, entries)
		}
	}
	// createObjectURL in bracket/concat spelling is a blob
	// worker; a lookalike object's method is not.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<script>new Worker(URL["createObject"+"URL"](blob))</script>`),
	})
	if _, ok := verdicts(entries)[VerdictInlineScript]; !ok {
		t.Errorf("createObjectURL concat entries = %+v, want inline", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<script>new Worker(new URL("/w.js", location.href))</script>`),
	})
	if e, ok := verdicts(entries)[VerdictSameOriginScript]; !ok || e.Loud {
		t.Errorf("new URL relative entries = %+v, want quiet same-origin", entries)
	}
}

// Loopback http is a secure context in every WHATWG
// spelling, including percent-encoded hosts; lookalike
// hosts that merely start with a loopback spelling are not.
func TestWave62LoopbackAndHostSpellings(t *testing.T) {
	quiet := []struct{ pageURL, body string }{
		{"http://127.0.0.1/app", `new Worker("http://127.1/w.js")`},
		{"http://127.0.0.1/app", `new Worker("http://0x7f000001/w.js")`},
		{"http://127.0.0.1/app", `new Worker("http://2130706433/w.js")`},
		{"http://127.0.0.1/app", `new Worker("http://0177.0.0.1/w.js")`},
		{"http://127.0.0.1/app", `new Worker("http://[::ffff:127.0.0.1]/w.js")`},
		{"http://[::1]/app", `new Worker("http://[0:0:0:0:0:0:0:1]/w.js")`},
		{"http://localhost/app", `new Worker("http://localhost./w.js")`},
		{"http://dev.localhost/app", `new Worker("http://dev.localhost/w.js")`},
		{"http://127.0.0.1/app", `new Worker("http://%31%32%37.0.0.1/w.js")`},
		{"http://localhost/app", `new Worker("http://%6cocalhost/w.js")`},
		{"https://app.example.test/app", `new Worker("https://APP.example.test./w.js")`},
		{"https://app.example.test/app", `new Worker("https:cdn.other.test/w.js")`},
		{"https://app.example.test/app", `new Worker("https:/cdn.other.test/w.js")`},
	}
	for _, tc := range quiet {
		entries := Analyze([]models.Exchange{page(tc.pageURL, tc.body)})
		if len(entries) != 1 || entries[0].Loud {
			t.Errorf("%s %q entries = %+v, want one quiet", tc.pageURL, tc.body, entries)
		}
	}
	for _, body := range []string{
		`new Worker("http://127.0.0.1.evil.example.test/w.js")`,
		`new Worker("http://localhost.evil.example.test/w.js")`,
		`new Worker("http://2130706433.evil.example.test/w.js")`,
		`new Worker("http://128.0.0.1/w.js")`,
		`new Worker("http://[::2]/w.js")`,
		`new Worker("https://%63dn.other.test/w.js")`,
		`new Worker("http:cdn.other.test/w.js")`,
		`new Worker("http:/cdn.other.test/w.js")`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", body),
		})
		by := verdicts(entries)
		if !by[VerdictCrossOriginScript].Loud {
			t.Errorf("body %q entries = %+v, want cross loud", body, entries)
		}
	}
}

// Identity/method padding aggregates to one entry, empty
// identities are not listed, Detail stays one line, input
// order does not change the result, and script URLs, hosts,
// tokens and inline code never reach the output.
func TestWave62AggregationPaddingSecretsDeterminism(t *testing.T) {
	body := `<script>new Worker("http://user:s3cr3tpass@cdn.other.test/w.js?token=s3cr3ttoken");` +
		`new Worker("data:text/javascript,s3cr3tcode")</script>`
	mk := func(identity, method string) models.Exchange {
		return models.Exchange{IdentityLabel: identity, Method: method,
			Status: 200, URL: "https://app.example.test/users/42/app%0aFAKELINE",
			ResponseBody: body}
	}
	exchanges := []models.Exchange{
		mk(" alice ", " get "), mk("alice", "GET"), mk("", "GET"),
		mk("   ", "GET"), mk("alice\nFAKELINE", "GET"),
	}
	entries := Analyze(exchanges)
	reversed := make([]models.Exchange, len(exchanges))
	for i, ex := range exchanges {
		reversed[len(exchanges)-1-i] = ex
	}
	if got := Analyze(reversed); !reflect.DeepEqual(entries, got) {
		t.Fatalf("reversed input differs:\n%+v\n%+v", entries, got)
	}
	for _, e := range entries {
		if e.Method != "GET" {
			t.Errorf("method = %q, want GET", e.Method)
		}
		if !reflect.DeepEqual(e.Identities, []string{"alice"}) {
			t.Errorf("identities = %q, want [alice]", e.Identities)
		}
		d := e.Detail()
		if strings.ContainsAny(d, "\n\r") {
			t.Errorf("detail is not one line: %q", d)
		}
		for _, secret := range []string{
			"s3cr3tpass", "s3cr3ttoken", "s3cr3tcode",
			"cdn.other.test", "FAKELINE",
		} {
			if strings.Contains(d, secret) || strings.Contains(e.Template, secret) {
				t.Errorf("output leaks %q: %q template %q", secret, d, e.Template)
			}
		}
	}
	if len(entries) == 0 {
		t.Fatal("no entries")
	}
}

// Empty, malformed and huge inputs stay bounded and
// correct: nested template literals, many comments, long
// literal concatenations and stray tag punctuation.
func TestWave62HugeAndMalformed(t *testing.T) {
	for _, body := range []string{
		"", "<", "<script", "<div = = =>", "<div /// >",
		"<script>new Worker(", "<script>new Worker(\"unterminated",
		"`${`${`${", strings.Repeat("<!--", 5000),
		strings.Repeat("<template>", 3000),
	} {
		_ = Analyze([]models.Exchange{page("https://app.example.test/app", body)})
	}
	// Deeply nested template interpolations around one real
	// construction: counted once, no exponential blowup.
	nested := "<script>const s = " + strings.Repeat("`${", 2000) +
		`new Worker("/w.js")` + strings.Repeat("}`", 2000) + ";</script>"
	entries := Analyze([]models.Exchange{page("https://app.example.test/app", nested)})
	if e, ok := verdicts(entries)[VerdictSameOriginScript]; !ok || e.Hits != 1 {
		t.Fatalf("nested template entries = %+v, want one same-origin", entries)
	}
	// Many comments before one real construction.
	comments := "<script>" + strings.Repeat("/* x */ // y\n", 8000) +
		`new Worker("/w.js")</script>`
	entries = Analyze([]models.Exchange{page("https://app.example.test/app", comments)})
	if e, ok := verdicts(entries)[VerdictSameOriginScript]; !ok || e.Hits != 1 {
		t.Fatalf("many comments entries = %+v, want one same-origin", entries)
	}
	// Long literal concatenation still resolves.
	concat := `<script>new Worker("https://cdn.other.test` +
		strings.Repeat(`" + "/x`, 4000) + `")</script>`
	entries = Analyze([]models.Exchange{page("https://app.example.test/app", concat)})
	if _, ok := verdicts(entries)[VerdictCrossOriginScript]; !ok {
		t.Fatalf("long concat entries = %+v, want cross-origin", entries)
	}
	// Huge body with no worker spelling: prefilter keeps it
	// cheap and quiet.
	huge := "<html><body>" + strings.Repeat("<p>hello world</p>", 12000) + "</body></html>"
	if entries = Analyze([]models.Exchange{
		page("https://app.example.test/app", huge),
	}); len(entries) != 0 {
		t.Fatalf("huge prose entries = %+v, want none", entries)
	}
}
