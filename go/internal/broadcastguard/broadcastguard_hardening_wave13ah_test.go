package broadcastguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening extra wave 13 AH (2026-12-20): inert-content,
// bogus/abrupt comments, real-handler allowlist,
// bracket-concat member names, repeated/frame global
// qualifiers, hashbang and Annex B comments,
// regex-after-keyword, WHATWG URL and unicode
// aggregation parity with bluetoothguard. Only
// executable code may flag.

func wave13AHVerdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestWave13AHFalsePositives(t *testing.T) {
	bodies := []string{
		`<div onbanana="new BroadcastChannel('x')"></div>`,
		`<div></div onclick="new BroadcastChannel('x')">`,
		`<div once="new BroadcastChannel('x')"></div>`,
		`<div online="new BroadcastChannel('x')"></div>`,
		`<? <script>new BroadcastChannel('x')</script> ?>`,
		`<!DOCTYPE x [ <script>new BroadcastChannel('x')</script> ]>`,
		`</ x><p>new BroadcastChannel('x')</p>`,
		`<textarea><script>new BroadcastChannel('x')</script></textarea>`,
		`<title><script>new BroadcastChannel('x')</script></title>`,
		`<style><script>new BroadcastChannel('x')</script></style>`,
		`<template><script>new BroadcastChannel('x')</script></template>`,
		`<template><template></template><script>new BroadcastChannel('x')</script></template>`,
		`<noscript><script>new BroadcastChannel('x')</script></noscript>`,
		`<plaintext><script>new BroadcastChannel('x')</script>`,
		`<script type="importmap">{"x":"new BroadcastChannel('x')"}</script>`,
		`<script>function f(){return /new BroadcastChannel(/}</script>`,
		"<script><!-- new BroadcastChannel('x')\n</script>",
		"#!new BroadcastChannel('x')\nconst x=1",
		`<script>new foo.top.BroadcastChannel('x')</script>`,
		`<script>new myparent.BroadcastChannel('x')</script>`,
		`<script>new window['Broadcast'+'Channel2']('x')</script>`,
		`<script>Reflect.construct(foo.BroadcastChannel,['x'])</script>`,
		`<script>x.Reflect.construct(BroadcastChannel,['x'])</script>`,
		`<!--><p>new BroadcastChannel('x')</p>`,
		`<!-- x --!><p>new BroadcastChannel('x')</p>`,
		`<!-- <script>new BroadcastChannel('x')</script>`,
		`<div onclick="safe()" onclick="new BroadcastChannel('x')"></div>`,
	}
	for _, body := range bodies {
		if got := wave13AHVerdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave13AHVerdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
}

func TestWave13AHTruePositives(t *testing.T) {
	cases := []string{
		`<!--><script>new BroadcastChannel('x')</script>`,
		`<!---><script>new BroadcastChannel('x')</script>`,
		`<!-- x --!><script>new BroadcastChannel('x')</script>`,
		`<script>new window['Broadcast'+'Channel']('x')</script>`,
		`<script>new window?.['BroadcastChannel']('x')</script>`,
		`<script>new window.window.BroadcastChannel('x')</script>`,
		`<script>new self.globalThis.BroadcastChannel('x')</script>`,
		`<script>new top.BroadcastChannel('x')</script>`,
		`<script>new parent.BroadcastChannel('x')</script>`,
		`<script>Reflect?.construct(BroadcastChannel,['x'])</script>`,
		`<script>window.Reflect.construct(BroadcastChannel,['x'])</script>`,
		`<script>Reflect.construct(parent.BroadcastChannel,['x'])</script>`,
		`<script>Ref\u006cect.construct(BroadcastChannel,['x'])</script>`,
		`<textarea onclick="new BroadcastChannel('x')">x</textarea>`,
		`<script src="/x.js" onerror="new BroadcastChannel('x')"></script>`,
		`<div onclick="new BroadcastChannel('x')"></div>`,
		`<DIV ONCLICK="new BroadcastChannel('x')"></DIV>`,
		`<script type="module">new BroadcastChannel('x')</script>`,
		`<script>function f(){return /x/.test(s)} new BroadcastChannel('x')</script>`,
		`<script>const y=a/b; new BroadcastChannel('x')</script>`,
		"#!/usr/bin/env node\nnew BroadcastChannel('x')",
	}
	for _, body := range cases {
		got := wave13AHVerdicts(body, "https://app.example.test/x")
		if got[VerdictChannel] == 0 {
			t.Errorf("missed %q: %v", body, got)
		}
	}
}

func TestWave13AHURLAggregationSecrets(t *testing.T) {
	body := "<script>new BroadcastChannel('x')</script>"
	for _, u := range []string{
		"ht\ttp://app.example.test/x",
		" http://app.example.test/x ",
		"http://localhost.evil.test/x",
		"http://127.0.0.1@evil.example.test/x",
	} {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) == 0 || !got[0].Loud {
			t.Errorf("want loud for %q: %+v", u, got)
		}
	}
	for _, u := range []string{
		"http://%6cocalhost/x",
		"http://0177.0.0.1/x",
		"http://127.0.0.1./x",
	} {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) == 0 {
			t.Errorf("want quiet entry for %s", u)
		}
		for _, e := range got {
			if e.Loud {
				t.Errorf("loopback marked loud for %s: %+v", u, e)
			}
		}
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: "alice\u200b", Method: "G\u00a0ET", Status: 200, URL: "https://app.example.test/items/123", ResponseBody: body},
		{IdentityLabel: "\u00a0alice\ufeff", Method: "get", Status: 201, URL: "https://app.example.test/items/456", ResponseBody: body},
	})
	if len(got) != 1 || got[0].Hits != 2 || got[0].Method != "GET" ||
		len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" {
		t.Fatalf("unicode padding split aggregation: %+v", got)
	}
	secret := "SECRETVALUE13AH"
	got = Analyze([]models.Exchange{ex(
		"https://app.example.test/reset/"+secret+"?token="+secret, body)})
	if len(got) == 0 {
		t.Fatal("secret-bearing URL not scanned")
	}
	for _, e := range got {
		if strings.Contains(e.Template, secret) ||
			strings.Contains(e.Detail(), secret) {
			t.Errorf("secret leaked: template %q detail %q", e.Template, e.Detail())
		}
	}
	if got := Analyze(nil); len(got) != 0 {
		t.Errorf("nil exchanges: %+v", got)
	}
	past := strings.Repeat("a", maxBodyScan) + body
	if got := Analyze([]models.Exchange{ex("https://app.example.test/x", past)}); len(got) != 0 {
		t.Errorf("shape past scan bound flagged: %+v", got)
	}
}
