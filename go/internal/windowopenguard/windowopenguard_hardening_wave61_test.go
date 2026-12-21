package windowopenguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 61: only executable shapes count, real
// spellings (aliases, bracket/concat, call/apply, handler,
// javascript: and srcdoc code) still count, loopback and
// same-scheme spellings are not cross-origin, and output
// never carries secrets or injected lines.

const wave61Cross = `window.open("https://partner.example.net/x")`

func wave61Entries(body string) []Entry {
	return Analyze([]models.Exchange{
		page("https://app.example.test/dashboard", body),
	})
}

func TestWave61NonExecutableQuiet(t *testing.T) {
	quiet := []string{
		`<script>// ` + wave61Cross + "\n/* " + wave61Cross + ` */</script>`,
		`<script>const s = "` + wave61Cross + `"; const t = '` + wave61Cross + `';</script>`,
		`<p>Call ` + wave61Cross + ` to continue</p>`,
		`<textarea>` + wave61Cross + `</textarea>`,
		`<title>` + wave61Cross + `</title>`,
		`<style>/* ` + wave61Cross + ` */</style>`,
		`<xmp>` + wave61Cross + `</xmp>`,
		`<template><template>` + wave61Cross + `</template></template>`,
		`<template><textarea></template></textarea>` + wave61Cross + `</template>`,
		`<noscript>` + wave61Cross + `</noscript>`,
		`<plaintext>` + wave61Cross,
		`<script type="application/json">` + wave61Cross + `</script>`,
		`<script type="text/plain">` + wave61Cross + `</script>`,
		`<script src="/app.js">` + wave61Cross + `</script>`,
		`<div once="window.open('https://partner.example.net/x')" onbanana="window.open('https://partner.example.net/x')">x</div>`,
		`<div>x</div onclick="window.open('https://partner.example.net/x')">`,
		`<script>function f(){ return /window\.open\("https:\/\/partner\.example\.net\/x"\)/; }</script>`,
		"<script><!-- " + wave61Cross + "\n</script>",
		"#!/usr/bin/env node\n// " + wave61Cross,
		`<textarea><a target="_blank" href="https://partner.example.net/x">x</a></textarea>`,
		`<a target="_blank" rel="noopener" href="https://partner.example.net/x">x</a>`,
		`<iframe sandbox srcdoc="&lt;script&gt;window.open('https://partner.example.net/x')&lt;/script&gt;"></iframe>`,
		`<iframe sandbox="allow-same-origin" srcdoc="&lt;script&gt;window.open('https://partner.example.net/x')&lt;/script&gt;"></iframe>`,
		`<script>foo.open("https://partner.example.net/x"); window.open2("https://partner.example.net/x"); opener.open("https://partner.example.net/x"); const x = window.opener;</script>`,
	}
	for _, body := range quiet {
		if entries := wave61Entries(body); len(entries) != 0 {
			t.Errorf("body %q entries = %+v, want none", body, entries)
		}
	}
}

func TestWave61RealSpellingsCount(t *testing.T) {
	loud := []string{
		`<script>self.open("https://partner.example.net/x")</script>`,
		`<script>globalThis.open("https://partner.example.net/x")</script>`,
		`<script>top.open("https://partner.example.net/x")</script>`,
		`<script>parent.open("https://partner.example.net/x")</script>`,
		`<script>window.window.open("https://partner.example.net/x")</script>`,
		`<script>window['open']("https://partner.example.net/x")</script>`,
		`<script>window['op'+'en']("https://partner.example.net/x")</script>`,
		`<script>window?.open("https://partner.example.net/x")</script>`,
		`<script>window.open?.("https://partner.example.net/x")</script>`,
		`<script>\u0077indow.open("https://partner.example.net/x")</script>`,
		`<script>window['\u006fpen']("https://partner.example.net/x")</script>`,
		`<script>const o = window.open; o("https://partner.example.net/x")</script>`,
		`<script>const w = window; w.open("https://partner.example.net/x")</script>`,
		`<script>const {open} = window; open("https://partner.example.net/x")</script>`,
		`<script>const {open: o} = globalThis; o("https://partner.example.net/x")</script>`,
		`<script>window.open.call(window, "https://partner.example.net/x")</script>`,
		`<script>window.open.apply(window, ["https://partner.example.net/x", "_blank"])</script>`,
		`<button onclick="window.open('https://partner.example.net/x')">go</button>`,
		`<a href="javascript:window.open('https://partner.example.net/x')">go</a>`,
		`<iframe srcdoc="&lt;script&gt;window.open('https://partner.example.net/x')&lt;/script&gt;"></iframe>`,
		`<iframe sandbox="allow-scripts" srcdoc="&lt;script&gt;window.open('https://partner.example.net/x')&lt;/script&gt;"></iframe>`,
		`<script>window.open("https://partner.example.net/x", "_blank", "noopener=false")</script>`,
		`<script>window.open("https://partner.example.net/x", "_blank", "noopener=0,opener")</script>`,
		`<script>window.open("https://partner.example.net/x", "_blank", "noopener,noopener=false")</script>`,
		`<script>const x = {window: 1}; window.open("https://partner.example.net/x")</script>`,
		`<script>const {open: o = fallback} = window; o("https://partner.example.net/x")</script>`,
	}
	for _, body := range loud {
		entries := wave61Entries(body)
		if _, ok := verdicts(entries)[VerdictCrossOriginNoNoopener]; !ok {
			t.Errorf("body %q entries = %+v, want cross-origin loud", body, entries)
		}
	}
	protected := []string{
		`<script>window.open("https://partner.example.net/x", "_blank", "NoOpener")</script>`,
		`<script>window.open("https://partner.example.net/x", "_blank", "width=800; noreferrer")</script>`,
		`<script>window.open("https://partner.example.net/x", "_blank", "opener,noopener")</script>`,
		`<script>window.open("https://partner.example.net/x", "_blank", "noopener,noopener")</script>`,
		`<script>window.open("https://partner.example.net/x", "_blank", "noopener = yes")</script>`,
	}
	for _, body := range protected {
		entries := wave61Entries(body)
		if e, ok := verdicts(entries)[VerdictProtected]; !ok || e.Loud {
			t.Errorf("body %q entries = %+v, want protected", body, entries)
		}
	}
}

func TestWave61AliasOrderReassignmentShadow(t *testing.T) {
	quiet := []string{
		`<script>o("https://partner.example.net/x"); const o = window.open;</script>`,
		`<script>let o = window.open; o = modal.open; o("https://partner.example.net/x")</script>`,
		`<script>const window = {open(u){}}; window.open("https://partner.example.net/x")</script>`,
		`<script>function f(window){ window.open("https://partner.example.net/x") }</script>`,
		`<script>const open = modal.open; open("https://partner.example.net/x")</script>`,
	}
	for _, body := range quiet {
		if entries := wave61Entries(body); len(entries) != 0 {
			t.Errorf("body %q entries = %+v, want none", body, entries)
		}
	}
	// A shadowed window/open local does not hide the
	// qualified global spelling.
	for _, body := range []string{
		`<script>const window = {}; globalThis.open("https://partner.example.net/x")</script>`,
		`<script>const open = modal.open; window.open("https://partner.example.net/x")</script>`,
	} {
		if _, ok := verdicts(wave61Entries(body))[VerdictCrossOriginNoNoopener]; !ok {
			t.Errorf("body %q want cross-origin loud", body)
		}
	}
}

func TestWave61OriginSpellings(t *testing.T) {
	same := []struct{ pageURL, body string }{
		{"http://127.0.0.1:8080/x", `window.open("http://127.1:8080/y")`},
		{"http://127.0.0.1:8080/x", `window.open("http://0x7f000001:8080/y")`},
		{"http://127.0.0.1:8080/x", `window.open("http://2130706433:8080/y")`},
		{"http://127.0.0.1:8080/x", `window.open("http://[::1]:8080/y")`},
		{"http://localhost:8080/x", `window.open("http://localhost.:8080/y")`},
		{"https://app.example.test/x", `window.open("https://app%2eexample%2etest/y")`},
		{"https://app.example.test/x", `window.open("https:partner.example.net/y")`},
		{"https://app.example.test/x", `window.open("https:/partner.example.net/y")`},
		{"https://app.example.test/x", `window.open("//app.example.test:443/y")`},
		{"https://app.example.test/x", `window.open("https://app.example.test./y")`},
	}
	for _, tc := range same {
		entries := Analyze([]models.Exchange{page(tc.pageURL, tc.body)})
		if _, ok := verdicts(entries)[VerdictSameOrigin]; !ok {
			t.Errorf("page %q body %q entries = %+v, want same-origin", tc.pageURL, tc.body, entries)
		}
	}
	cross := []struct{ pageURL, body string }{
		{"https://app.example.test/x", `window.open("http:partner.example.net/y")`},
		{"https://app.example.test/x", `window.open("http:/partner.example.net/y")`},
		{"https://app.example.test/x", `window.open("https:\\\\partner.example.net/y")`},
		{"https://app.example.test/x", `window.open("/\\partner.example.net/y")`},
		{"https://app.example.test/x", `window.open("https://%70artner.example.net/y")`},
		{"http://127.0.0.1:8080/x", `window.open("http://partner.example.net:8080/y")`},
	}
	for _, tc := range cross {
		entries := Analyze([]models.Exchange{page(tc.pageURL, tc.body)})
		if _, ok := verdicts(entries)[VerdictCrossOriginNoNoopener]; !ok {
			t.Errorf("page %q body %q entries = %+v, want cross-origin loud", tc.pageURL, tc.body, entries)
		}
	}
}

func TestWave61AggregationSecretsDeterminismBounds(t *testing.T) {
	body := `<script>window.open("https://user:SECRETTOKEN@partner.example.net/x?token=SECRETTOKEN;y;jsessionid=SECRETTOKEN")</script>`
	exchanges := []models.Exchange{
		{IdentityLabel: " alice\n", Method: " get\n", Status: 200,
			URL: "https://app.example.test/dash;jsessionid=SECRETTOKEN/%0aFAKE", ResponseBody: body},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/dash;jsessionid=OTHER/%0aFAKE", ResponseBody: body},
	}
	entries := Analyze(exchanges)
	if len(entries) != 1 || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 1 || entries[0].Method != "GET" {
		t.Fatalf("entries = %+v, want one aggregated entry", entries)
	}
	detail := entries[0].Detail()
	if strings.Contains(detail, "SECRETTOKEN") || strings.Contains(detail, "\n") ||
		strings.Contains(detail, "partner.example") {
		t.Fatalf("detail leaks or injects: %q", detail)
	}
	if again := Analyze(exchanges); !reflect.DeepEqual(entries, again) {
		t.Fatalf("non-deterministic: %+v vs %+v", entries, again)
	}
	// Bounded: deep template nesting and many unbalanced
	// calls neither hang nor hide a later real call.
	huge := strings.Repeat("<script>window.open(</script>", 4000) +
		`<script>` + wave61Cross + `</script>`
	if _, ok := verdicts(wave61Entries(huge))[VerdictCrossOriginNoNoopener]; !ok {
		t.Fatal("huge body hid the real call")
	}
	// Pathological template nesting is bounded, and a
	// call inside a template interpolation still counts.
	_ = wave61Entries(strings.Repeat("`${", 5000))
	nested := "<script>const s = `${`${" + wave61Cross + "}`}`;</script>"
	if _, ok := verdicts(wave61Entries(nested))[VerdictCrossOriginNoNoopener]; !ok {
		t.Fatal("template interpolation hid the real call")
	}
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("empty entries = %+v", entries)
	}
	if entries := wave61Entries("\x00\xff<scr"); len(entries) != 0 {
		t.Fatalf("malformed entries = %+v", entries)
	}
}
