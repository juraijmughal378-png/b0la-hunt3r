package opfsguard

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 58 (2026-12-17): only executable code
// may flag — bogus comments, CDATA, lookalike/closing-tag
// handlers, Annex B / hashbang comments, regex literals
// after keywords and inert-container content quoted
// inside a template stay quiet — while qualified,
// bracket, concatenated, escape-spelled, javascript: URL
// and iframe srcdoc spellings of the real API count.
// Identity/method/template padding must not split
// aggregation or inject detail lines, secrets never
// reach output, output is deterministic under reordering,
// and pathological nesting stays bounded-time.

func wave58Verdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestWave58FalsePositives(t *testing.T) {
	bodies := []string{
		// Lookalike / non-handler attributes and
		// attributes on closing tags never run.
		`<div onbanana="navigator.storage.getDirectory()"></div>`,
		`<div data-onclick="navigator.storage.getDirectory()"></div>`,
		`<div></div onclick="navigator.storage.getDirectory()">`,
		`<div href="javascript:navigator.storage.getDirectory()"></div>`,
		// Bogus comments / declarations: markup spelled
		// inside is inert text.
		`<? <script>navigator.storage.getDirectory()</script> ?>`,
		`<!doctype html [ <!entity x "<script>navigator.storage.getDirectory()</script>"> ]><p>x</p>`,
		`<svg><![CDATA[<script>navigator.storage.getDirectory()</script>]]></svg>`,
		// A close tag quoted in a textarea inside a
		// template does not end the template early.
		`<template><textarea></template></textarea><script>navigator.storage.getDirectory()</script></template>`,
		// Sandboxed srcdoc without allow-scripts is inert.
		`<iframe sandbox srcdoc="<script>navigator.storage.getDirectory()</script>"></iframe>`,
		`<iframe sandbox="allow-same-origin" srcdoc="<script>navigator.storage.getDirectory()</script>"></iframe>`,
		// Annex B HTML-like comments and hashbang.
		"<script><!-- navigator.storage.getDirectory() --></script>",
		"#! navigator.storage.getDirectory()\n",
		// Regex literals after keywords are not code.
		`<script>function f(){ return /navigator.storage.getDirectory()/; }</script>`,
		`<script>typeof /h.createSyncAccessHandle()/;</script>`,
		// Qualified / concatenated lookalikes.
		`<script>window2.navigator.storage.getDirectory()</script>`,
		`<script>foo.window.navigator.storage.getDirectory()</script>`,
		`<script>selfx.navigator.storage.getDirectory()</script>`,
		`<script>navigator['stor'+'age2'].getDirectory()</script>`,
		`<script>navigator.storage['getDirectory2']()</script>`,
		`<script>navigator.storage.getDirectory.call2(navigator.storage)</script>`,
		`<script>h.createSyncAccessHandle.apply2(h)</script>`,
		`<script>h['createSync'+'AccessHandle2']()</script>`,
	}
	for _, body := range bodies {
		if got := wave58Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave58Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
}

func TestWave58TruePositives(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{`<script>window['navigator']['storage']['getDirectory']()</script>`, `opfsguard_get_directory`},
		{`<script>window?.navigator.storage.getDirectory()</script>`, `opfsguard_get_directory`},
		{`<script>self['navi'+'gator']['stor'+'age']['get'+'Directory']()</script>`, `opfsguard_get_directory`},
		{"<script>navigator['stor\\x61ge'].getDirectory()</script>", `opfsguard_get_directory`},
		{"<script>navigator[`storage`][`getDirectory`]()</script>", `opfsguard_get_directory`},
		{`<script>h['createSync'+'AccessHandle']()</script>`, `opfsguard_sync_handle`},
		{`<script>h?.createSyncAccessHandle?.()</script>`, `opfsguard_sync_handle`},
		{`<a href="javascript:navigator.storage.getDirectory()">x</a>`, `opfsguard_get_directory`},
		{"<a href=\"java\tscript:navigator.storage.getDirectory()\">x</a>", `opfsguard_get_directory`},
		{`<form action="javascript:h.createSyncAccessHandle()"></form>`, `opfsguard_sync_handle`},
		{`<iframe srcdoc="<script>navigator.storage.getDirectory()</script>"></iframe>`, `opfsguard_get_directory`},
		{`<iframe sandbox="allow-scripts" srcdoc="<script>h.createSyncAccessHandle()</script>"></iframe>`, `opfsguard_sync_handle`},
		{`<div ONCLICK="navigator&#46;storage.getDirectory()"></div>`, `opfsguard_get_directory`},
		{`<div ontransitionrun="navigator.storage.getDirectory()"></div>`, `opfsguard_get_directory`},
		{`<script>let x=a/b; navigator.storage.getDirectory()</script>`, `opfsguard_get_directory`},
		{`<script>let r=/x/; navigator.storage.getDirectory()</script>`, `opfsguard_get_directory`},
		{"<script><!--\nnavigator.storage.getDirectory()\n--></script>", `opfsguard_get_directory`},
		{"#!/usr/bin/env node\nnavigator.storage.getDirectory()", `opfsguard_get_directory`},
		{`<?php echo 1; ?><script>navigator.storage.getDirectory()</script>`, `opfsguard_get_directory`},
	}
	for _, c := range cases {
		got := wave58Verdicts(c.body, "https://app.example.test/x")
		if got[c.verdict] == 0 {
			t.Errorf("missed %q: want %s in %v", c.body, c.verdict, got)
		}
	}
}

func TestWave58LoopbackAndInsecure(t *testing.T) {
	body := "<script>navigator.storage.getDirectory()</script>"
	loud := []string{
		"http://127.16777216/x",
		"\x01http://app.example.test/x",
		"http://localhost.evil.example.test/x",
	}
	for _, u := range loud {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) == 0 || !got[0].Loud {
			t.Errorf("want loud for %q: %+v", u, got)
		}
	}
	quiet := []string{
		"http://[::ffff:127.0.0.1]/x",
		"http://017700000001/x",
		"http://127.16777215/x",
		"http://LOCALHOST/x",
		"http://localhost%2e/x",
		"ftp://app.example.test/x",
		"//app.example.test/x",
	}
	for _, u := range quiet {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) == 0 {
			t.Errorf("want quiet entry for %s", u)
		}
		for _, e := range got {
			if e.Loud {
				t.Errorf("loopback/non-http marked loud for %s: %+v", u, e)
			}
		}
	}
}

func TestWave58AggregationSecretsDeterminism(t *testing.T) {
	body := "<script>navigator.storage.getDirectory()</script>"
	got := Analyze([]models.Exchange{
		{IdentityLabel: "\u2066alice\u2069", Method: "G\u2066ET", Status: 200, URL: "https://app.example.test/items/123", ResponseBody: body},
		{IdentityLabel: "\u061calice\u180e", Method: "get", Status: 201, URL: "https://app.example.test/items/456", ResponseBody: body},
		{IdentityLabel: "alice\u2028forged", Method: "GET", Status: 200, URL: "https://app.example.test/items/789", ResponseBody: body},
	})
	if len(got) != 1 || got[0].Hits != 3 {
		t.Fatalf("unicode padding split aggregation: %+v", got)
	}
	for _, e := range got {
		if e.Method != "GET" || strings.ContainsAny(e.Detail(), "\n\r\u2028\u2029\u0085\u2066\u2069\u061c\u180e") {
			t.Errorf("padding leaked into output: %+v detail %q", e, e.Detail())
		}
	}
	// Unicode separators/format runes in a path segment
	// must not inject lines into the template/detail.
	got = Analyze([]models.Exchange{ex(
		"https://app.example.test/items%E2%80%A8forged%E2%80%AE/123", body)})
	if len(got) == 0 {
		t.Fatal("unicode-segment URL not scanned")
	}
	for _, e := range got {
		if strings.ContainsAny(e.Template+e.Detail(), "\u2028\u2029\u0085\u202e") {
			t.Errorf("template carries separator/format: %q", e.Template)
		}
	}
	// Secrets in subdomain, path token, query and body
	// string never reach template or detail.
	secret := "Ab3dEf6hIjKlMnOpQrStUv58"
	got = Analyze([]models.Exchange{ex(
		"https://"+secret+".example.test/reset/"+secret+"?token="+secret,
		`<script>const k="`+secret+`"; navigator.storage.getDirectory()</script>`)})
	if len(got) == 0 {
		t.Fatal("secret-bearing exchange not scanned")
	}
	for _, e := range got {
		if strings.Contains(e.Template, secret) || strings.Contains(e.Detail(), secret) {
			t.Errorf("secret leaked: template %q detail %q", e.Template, e.Detail())
		}
	}
	// Deterministic under reordering, exact equality.
	mk := func(method, url, id string, status int) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method, Status: status, URL: url, ResponseBody: body}
	}
	forward := []models.Exchange{
		mk("POST", "https://app.example.test/zeta/1", "bob", 201),
		mk("GET", "http://app.example.test/alpha/2", "alice", 200),
		mk("GET", "https://app.example.test/alpha/3", "alice", 200),
	}
	reversed := []models.Exchange{forward[2], forward[1], forward[0]}
	if a, b := Analyze(forward), Analyze(reversed); !reflect.DeepEqual(a, b) {
		t.Errorf("reorder changed output:\n%+v\n%+v", a, b)
	}
}

func TestWave58EmptyMalformedHuge(t *testing.T) {
	for _, body := range []string{"", " ", "<", "<script", "<!--", "<?", "<![CDATA[", "\x00\xff", "<iframe srcdoc=\"<script>"} {
		if got := wave58Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("malformed %q flagged: %v", body, got)
		}
	}
	if got := Analyze(nil); len(got) != 0 {
		t.Errorf("nil exchanges: %+v", got)
	}
	shape := "navigator.storage.getDirectory()"
	cases := []struct {
		name string
		body string
		want bool // shape counted
	}{
		// Nested template literals: linear lexing, the
		// innermost real call still counts; pathological
		// depth is bounded, not exponential/stack-bound.
		{"nested-templates", "<script>" + strings.Repeat("`${", 60) + shape + strings.Repeat("}`", 60) + "</script>", true},
		{"deep-templates", "<script>" + strings.Repeat("`${", 5000) + shape + strings.Repeat("}`", 5000) + "</script>", false},
		// Repeated unterminated \u{ must not rescan the
		// rest of the body per occurrence.
		{"unterminated-escapes", "<script>" + strings.Repeat(`\u{`, 60000) + ";" + shape + "</script>", true},
		// Many nested template elements, then a real
		// script: inert skipping stays linear.
		{"nested-template-elements", strings.Repeat("<template>", 6000) +
			strings.Repeat("</template>", 6000) + "<script>" + shape + "</script>", true},
		// Large benign script with no keyword fragment:
		// prefiltered before lexing.
		{"benign-huge", "<script>" + strings.Repeat("const x='hello world'; ", 8000) + "</script>", false},
		// Tens of thousands of concat parts in one
		// bracket member: folding stays bounded.
		{"concat-many", "<script>h[" + strings.Repeat("'a'+", 40000) + "'b']()</script>", false},
	}
	for _, c := range cases {
		start := time.Now()
		got := wave58Verdicts(c.body, "https://app.example.test/x")
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Errorf("%s took %v", c.name, elapsed)
		}
		if c.want && got["opfsguard_get_directory"] == 0 {
			t.Errorf("%s: shape missed: %v", c.name, got)
		}
		if !c.want && len(got) != 0 {
			t.Errorf("%s: unexpected entries: %v", c.name, got)
		}
	}
}
