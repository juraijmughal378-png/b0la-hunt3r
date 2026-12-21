package webtransportguard

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave18 AW: executable-surface parity with the
// sibling JS guards (inert containers, real handler
// attributes only, javascript: URLs, srcdoc), repeatable
// global qualifiers, alias/shadow tracking, regex-after-
// keyword and HTML-like comments, Cf/unicode-space
// normalisation, canonical loopback spellings, and
// bounded lexing of pathological templates/escapes.

func wave18Verdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestWave18NonExecutableQuiet(t *testing.T) {
	bodies := []string{
		`<div onbanana="new WebTransport()">x</div>`,
		`<textarea><script>new WebTransport()</script></textarea>`,
		`<template><script>new WebTransport()</script></template>`,
		`<noscript><script>new WebTransport()</script></noscript>`,
		`<style><script>new WebTransport()</script></style>`,
		`<title><script>new WebTransport()</script></title>`,
		`<xmp><script>new WebTransport()</script></xmp>`,
		`<plaintext><script>new WebTransport()</script>`,
		`<![CDATA[<script>new WebTransport()</script>]]>`,
		`</div onclick="new WebTransport()">`,
		`<iframe sandbox srcdoc="<script>new WebTransport()</script>"></iframe>`,
		`<script>class WebTransport{}; new WebTransport()</script>`,
		`<script>function f(WebTransport){return new WebTransport()}</script>`,
		`<script>import {x as WebTransport} from 'm'; new WebTransport()</script>`,
		`<script>const [WebTransport]=arr; new WebTransport()</script>`,
		`<script>function f(){return /new WebTransport()/}</script>`,
		`<script>const x=typeof /new WebTransport()/;</script>`,
		"<script>new WebTransport()\n--> new WebTransport()</script>",
		`<script>new WT(); const WT=WebTransport;</script>`,
		`<script>let WT=WebTransport; WT=Other; new WT()</script>`,
		`<script>let WT=WebTransport; WT++; new WT()</script>`,
	}
	for _, body := range bodies {
		got := wave18Verdicts(body, "https://app.example.test/x")
		want := 0
		if strings.Contains(body, "-->") {
			want = 1 // only the line before the HTML-like comment
		}
		total := 0
		for _, n := range got {
			total += n
		}
		if total != want {
			t.Errorf("body %q: hits %d want %d (%v)", body, total, want, got)
		}
	}
}

func TestWave18ExecutableSpellings(t *testing.T) {
	cases := []string{
		`<script src="/x.js" onload="new WebTransport()"></script>`,
		`<a href="javascript:new WebTransport()">x</a>`,
		`<iframe srcdoc="<script>new WebTransport()</script>"></iframe>`,
		`<iframe sandbox="allow-scripts" srcdoc="<script>new WebTransport()</script>"></iframe>`,
		`<script>new top.WebTransport()</script>`,
		`<script>new parent.WebTransport()</script>`,
		`<script>new window.window.WebTransport()</script>`,
		`<script>new window.top.WebTransport()</script>`,
		`<script>Reflect.construct((WebTransport),[])</script>`,
		`<script>Reflect.construct(window?.['WebTransport'],[])</script>`,
		`<script>new window?.['WebTransport']()</script>`,
		`<script>new window['Web'+'Transport']()</script>`,
		`<script>const WT=WebTransport; new WT()</script>`,
		`<script>const WT=window.WebTransport; const W2=WT; new W2()</script>`,
		`<script>const {WebTransport:WT}=window; new WT()</script>`,
		`<script>const {WebTransport:WT}=window.window; new WT()</script>`,
		`<script>const {'WebTransport':WT}=globalThis; Reflect.construct(WT,[])</script>`,
		`<script>class WebTransport{}; new window.WebTransport()</script>`,
		`<script>const WebTransport=((window.WebTransport)); new WebTransport()</script>`,
	}
	for _, body := range cases {
		if got := wave18Verdicts(body, "https://app.example.test/x"); got[VerdictConnect] != 1 {
			t.Errorf("missed %q: %v", body, got)
		}
	}
	if got := wave18Verdicts(
		`<script>t['create'+'BidirectionalStream']()</script>`,
		"https://app.example.test/x"); got[VerdictBidiStream] != 1 {
		t.Errorf("concat bidi missed: %v", got)
	}
}

func TestWave18NormalizationAndLoopback(t *testing.T) {
	body := `<script>new WebTransport()</script>`
	got := Analyze([]models.Exchange{
		{IdentityLabel: "al\u200bice\u00a0bob", Method: "G\u200bET",
			Status: 200, URL: "https://app.example.test/x\u202eevil",
			ResponseBody: body},
		{IdentityLabel: "alice bob", Method: "GET",
			Status: 200, URL: "https://app.example.test/xevil",
			ResponseBody: body},
	})
	if len(got) != 1 || got[0].Hits != 2 || got[0].Method != "GET" ||
		len(got[0].Identities) != 1 || got[0].Identities[0] != "alice bob" {
		t.Fatalf("Cf/NBSP spellings did not aggregate: %+v", got)
	}
	if strings.ContainsAny(got[0].Detail(), "\u200b\u202e") {
		t.Errorf("detail carries format characters: %q", got[0].Detail())
	}
	for _, u := range []string{
		"http://127。0。0。1/x", "http://ｌｏｃａｌｈｏｓｔ/x",
		"http://[::ffff:127.0.0.1]/x",
	} {
		for _, e := range Analyze([]models.Exchange{ex(u, body)}) {
			if e.Loud {
				t.Errorf("canonical loopback %s marked loud", u)
			}
		}
	}
}

func TestWave18BoundedLexing(t *testing.T) {
	for name, body := range map[string]string{
		"nested templates": "<script>const s=`" +
			strings.Repeat("${`", 2000) + strings.Repeat("}`", 2000) +
			"`;</script>",
		"unterminated unicode escapes": "<script>" +
			strings.Repeat(`\u{`, 5000) + "</script>",
	} {
		start := time.Now()
		_ = Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("%s took %v", name, took)
		}
	}
}
