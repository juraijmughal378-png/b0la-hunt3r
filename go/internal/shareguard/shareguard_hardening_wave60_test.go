package shareguard

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 60: raw-text/template content, unknown on* attrs and
// shadowed globals stay quiet; qualified/bracket/escape and
// activation spellings count; loopback folding; label/method
// padding aggregation; malformed/huge bounds.

func w60Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w60HTTPS = "https://app.example.test/x"
const w60Call = "navigator.share({url:location.href})"

func TestWave60NonExecutableInert(t *testing.T) {
	inert := []string{
		"<template><script>" + w60Call + "</script></template>",
		"<template><template><button onclick=\"" + w60Call + "\">x</button></template></template>",
		"<template><textarea></template></textarea><script>" + w60Call + "</script></template>",
		"<textarea><script>" + w60Call + "</script></textarea>",
		"<title><script>" + w60Call + "</script></title>",
		"<style><script>" + w60Call + "</script></style>",
		"<noscript><script>" + w60Call + "</script></noscript>",
		"<noscript><button onclick=\"" + w60Call + "\">x</button></noscript>",
		"<xmp><script>" + w60Call + "</script></xmp>",
		"<iframe><script>" + w60Call + "</script></iframe>",
		"<plaintext><script>" + w60Call + "</script>",
		"<svg><![CDATA[<script>" + w60Call + "</script>]]></svg>",
		"<script><!-- " + w60Call + "\n</script>",
		"<script>\n--> " + w60Call + "\n</script>",
		"<script>function f(){ return /navigator.share()/; }</script>",
		"<script>const ok = typeof /navigator.share()/;</script>",
		// Unknown on* attributes are inert data, not handlers.
		"<button once=\"" + w60Call + "\">x</button>",
		"<button onbanana=\"" + w60Call + "\">x</button>",
		"<button online=\"" + w60Call + "\">x</button>",
		"<button onshare=\"" + w60Call + "\">x</button>",
		// Attributes on a close tag never run.
		"</div onclick=\"" + w60Call + "\">",
		// Shadowed globals: a local binding is not the platform API.
		"<script>let navigator = {share(){}}; navigator.share({});</script>",
		"<script>function f(navigator){ navigator.share({}); }</script>",
		"<script>const f = (navigator) => navigator.share({});</script>",
		"<script>const f = navigator => navigator.share({});</script>",
		"<script>try{}catch(navigator){ navigator.share({}); }</script>",
		"<script>const {navigator} = thing; navigator.share({});</script>",
		"<script>let window = {navigator:{share(){}}}; window.navigator.share({});</script>",
		"<script>let self = {navigator:{share(){}}}; self.navigator.share({});</script>",
		// javascript: URLs only run on activation-capable pairs.
		"<div href=\"javascript:" + w60Call + "\">x</div>",
		"<a href=\"https://app.example.test/\">x</a>",
		"<iframe sandbox srcdoc=\"<script>" + w60Call + "</script>\"></iframe>",
	}
	for _, body := range inert {
		if got := w60Verdicts(body, w60HTTPS); len(got) != 0 {
			t.Errorf("non-executable flagged %q: %v", body, got)
		}
	}
	// Positive controls: real code after an inert container,
	// a known handler, and a qualified global under a bare
	// shadow still count.
	for _, body := range []string{
		"<template><script>" + w60Call + "</script></template><script>" + w60Call + "</script>",
		"<textarea>text</textarea><button onclick=\"" + w60Call + "\">x</button>",
		"<script>let navigator = {}; window.navigator.share({});</script>",
		"<script>let window = {}; navigator.share({});</script>",
		"<script>if (navigator) { navigator.share({}); }</script>",
	} {
		if got := w60Verdicts(body, w60HTTPS); got[VerdictShare] != 1 {
			t.Errorf("executable missed %q: %v", body, got)
		}
	}
}

func TestWave60QualifiedBracketEscapeShapes(t *testing.T) {
	share := []string{
		"<script>window['navigator'].share({})</script>",
		"<script>navigator?.['share']({})</script>",
		"<script>navigator['sh'+'are']({})</script>",
		"<script>self.navigator.share.call(navigator,{})</script>",
		"<script>'share' in (navigator)</script>",
		"<script>typeof ((navigator.share)) === 'function'</script>",
		"<button onclick=\"&#110;avigator.&#115;hare()\">x</button>",
		"<script src=\"x.js\" onerror=\"" + w60Call + "\"></script>",
		"<a href=\"javascript:" + w60Call + "\">x</a>",
		"<a href=\" java\tscript:" + w60Call + "\">x</a>",
		"<form action=\"javascript:" + w60Call + "\"></form>",
		"<button formaction=\"javascript:" + w60Call + "\">x</button>",
		"<iframe srcdoc=\"<script>" + w60Call + "</script>\"></iframe>",
		"<iframe sandbox=\"allow-scripts\" srcdoc=\"<script>" + w60Call + "</script>\"></iframe>",
	}
	for _, body := range share {
		if got := w60Verdicts(body, w60HTTPS); got[VerdictShare] != 1 {
			t.Errorf("share shape %q: %v", body, got)
		}
	}
	canShare := []string{
		"<script>window['nav'+'igator']['canShare']({})</script>",
		"<script>('canShare') in window?.navigator</script>",
		"<script>globalThis.navigator.canShare.apply(navigator,[{}])</script>",
	}
	for _, body := range canShare {
		if got := w60Verdicts(body, w60HTTPS); got[VerdictCanShare] != 1 {
			t.Errorf("canShare shape %q: %v", body, got)
		}
	}
}

func TestWave60LoopbackSpellings(t *testing.T) {
	body := "<script>" + w60Call + "</script>"
	quiet := []string{
		"http://ｌocalhost/x", "http://app。localhost/x",
		"http://１２７.0.0.1/x", "http://127。0。0。1/x",
		"http://[::ffff:7f00:1]/x", "http://0177.1/x",
		"http://0x7f.1/x", "http://%6cocalhost/x",
	}
	for _, u := range quiet {
		got := w60Verdicts(body, u)
		if got[VerdictShare] != 1 || got[VerdictInsecureContext] != 0 {
			t.Errorf("loopback %s: %v", u, got)
		}
	}
	// 0.0.0.0 routes local on some OSes but browsers do not
	// treat it as a secure context, so it stays loud.
	for _, u := range []string{
		"http://0.0.0.0/x", "http://[::]/x",
		"http://localhost.evil.test/x", "http://128.0.0.1/x",
		"http://[::ffff:128.0.0.1]/x",
	} {
		if got := w60Verdicts(body, u); got[VerdictInsecureContext] != 1 {
			t.Errorf("insecure %s: %v", u, got)
		}
	}
}

func TestWave60SecretAggregationDeterminism(t *testing.T) {
	const secret = "s3cr3t-value-9f8e7d6c"
	body := "<script>navigator.share({url:'https://x.test/?token=" + secret + "'})</script>"
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice\u200b\u2028FAKE, bob ", Method: "G\u00a0ET\u200b", Status: 200,
			URL:          "https://user:" + secret + "@app.example.test/reset/Ab3dEf7hIjKlMnOpQrStUvWx%e2%80%a8?token=" + secret,
			ResponseBody: body},
		{IdentityLabel: "alice FAKE bob", Method: "get", Status: 201,
			URL:          "https://app.example.test/reset/Ab3dEf7hIjKlMnOpQrStUvWx%e2%80%a8",
			ResponseBody: body},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 ||
		got[0].Identities[0] != "alice FAKE bob" || got[0].Method != "GET" {
		t.Fatalf("aggregation: %+v", got)
	}
	if strings.Contains(got[0].Detail(), secret) ||
		strings.Contains(got[0].Detail(), "\n") ||
		strings.Contains(got[0].Detail(), "\u2028") ||
		strings.Contains(got[0].Template, "Ab3dEf7hIjKlMnOpQrStUvWx") {
		t.Errorf("secret/injection leak: %q template %q", got[0].Detail(), got[0].Template)
	}
	// Determinism with several handler attributes (map
	// iteration must not leak into the output).
	multi := "<button onclick=\"" + w60Call + "\" onfocus=\"navigator.canShare({})\" onblur=\"" + w60Call + "\">x</button>"
	fwd := Analyze([]models.Exchange{ex(w60HTTPS, multi), ex("http://app.example.test/b", multi)})
	rev := Analyze([]models.Exchange{ex("http://app.example.test/b", multi), ex(w60HTTPS, multi)})
	if fmt.Sprintf("%+v", fwd) != fmt.Sprintf("%+v", rev) || len(fwd) != 3 || !fwd[0].Loud {
		t.Errorf("determinism: %v vs %v", fwd, rev)
	}
}

func TestWave60MalformedHugeBounds(t *testing.T) {
	// Unicode whose lower-case form is shorter (Kelvin sign)
	// must not shift tag offsets or panic.
	kelvin := "<p>" + strings.Repeat("\u212a", 64) + "<script>" + w60Call + "</script>"
	if got := w60Verdicts(kelvin, "http://app.example.test/x"); got[VerdictInsecureContext] != 1 {
		t.Errorf("kelvin offset: %v", got)
	}
	// parseAttrs must make progress on a stray '>'.
	done := make(chan map[string]string, 1)
	go func() { done <- parseAttrs(`> > onclick="x()" >disabled`) }()
	select {
	case attrs := <-done:
		if attrs["onclick"] != "x()" {
			t.Errorf("attrs = %v", attrs)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("parseAttrs hung on stray >")
	}
	// Pathological nesting / unterminated escapes stay bounded.
	pathological := []string{
		"<script>const s = " + strings.Repeat("`${", 20000) + w60Call + "</script>",
		"<script>" + strings.Repeat(`\u{`, 20000) + w60Call + "</script>",
		"<script>" + strings.Repeat("a", maxBodyScan) + w60Call + "</script>",
		"<div " + strings.Repeat(`a="b" `, 40000) + ">" + strings.Repeat("<span title='x'>", 10000),
		"", "<", "<>", "<script", "\x00\xff<script>navigator.share(",
		"<template>" + strings.Repeat("<template>", 5000),
	}
	start := time.Now()
	for _, body := range pathological {
		_ = Analyze([]models.Exchange{ex(w60HTTPS, body)})
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("pathological bodies took %v", elapsed)
	}
}
