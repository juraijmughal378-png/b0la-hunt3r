package bluetoothguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening extra wave 13 AH (2026-12-20): bogus/abrupt
// comments, real-handler allowlist, bracket-concat member
// names, repeated/frame global qualifiers, hashbang and
// Annex B comments, regex-after-keyword, plus WHATWG URL
// and unicode aggregation parity. Only executable code
// may flag.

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
		`<div onbanana="navigator.bluetooth.requestDevice({})"></div>`,
		`<div></div onclick="navigator.bluetooth.requestDevice({})">`,
		`<div once="navigator.bluetooth.requestDevice({})"></div>`,
		`<div online="navigator.bluetooth.requestDevice({})"></div>`,
		`<? <script>navigator.bluetooth.requestDevice({})</script> ?>`,
		`<!DOCTYPE x [ <script>navigator.bluetooth.requestDevice({})</script> ]>`,
		`</ x><p>navigator.bluetooth.requestDevice({})</p>`,
		`<textarea><script>navigator.bluetooth.requestDevice({})</script></textarea>`,
		`<template><script>navigator.bluetooth.requestDevice({})</script></template>`,
		`<script type="importmap">{"x":"navigator.bluetooth.requestDevice({})"}</script>`,
		`<script>function f(){return /navigator.bluetooth.requestDevice()/}</script>`,
		`<script><!-- navigator.bluetooth.requestDevice({})` + "\n</script>",
		"#!navigator.bluetooth.requestDevice({})\nconst x=1",
		`<script>foo.top.navigator.bluetooth.requestDevice({})</script>`,
		`<script>myparent.navigator.bluetooth.requestDevice({})</script>`,
		`<script>navigator['blue'+'tooth2'].requestDevice({})</script>`,
		`<script>const f=navigator.bluetooth.requestDevice;</script>`,
		`<!--><p>navigator.bluetooth.requestDevice({})</p>`,
		`<!-- x --!><p>navigator.bluetooth.requestDevice({})</p>`,
		`<!-- <script>navigator.bluetooth.requestDevice({})</script>`,
		`<div onclick="safe()" onclick="navigator.bluetooth.requestDevice({})"></div>`,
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
	cases := []struct{ body, verdict string }{
		{`<!--><script>navigator.bluetooth.requestDevice({})</script>`, VerdictRequestDevice},
		{`<!---><script>navigator.bluetooth.requestDevice({})</script>`, VerdictRequestDevice},
		{`<!-- x --!><script>navigator.bluetooth.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>navigator['blue'+'tooth']['request'+'Device']({})</script>`, VerdictRequestDevice},
		{`<script>window['nav'+'igator'].bluetooth.requestLEScan({})</script>`, VerdictLeScan},
		{`<script>window.window.navigator.bluetooth.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>self.globalThis.navigator.bluetooth.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>top.navigator.bluetooth.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>parent.navigator.bluetooth.requestLEScan({})</script>`, VerdictLeScan},
		{`<script>navigator.bluetooth.requestDevice.apply(navigator.bluetooth,[{}])</script>`, VerdictRequestDevice},
		{`<script>navigator['bluetooth']['requestDevice']({})</script>`, VerdictRequestDevice},
		{`<script>nav\u0069gator.bluetooth.requestDevice({})</script>`, VerdictRequestDevice},
		{`<div onclick="navigator&#46;bluetooth&#46;requestDevice({})"></div>`, VerdictRequestDevice},
		{`<DIV ONCLICK="navigator.bluetooth.requestDevice({})"></DIV>`, VerdictRequestDevice},
		{`<script type="module">navigator.bluetooth.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>function f(){return /x/.test(s)} navigator.bluetooth.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>const y=a/b; navigator.bluetooth.requestDevice({})</script>`, VerdictRequestDevice},
		{"#!/usr/bin/env node\nnavigator.bluetooth.requestDevice({})", VerdictRequestDevice},
	}
	for _, c := range cases {
		got := wave13AHVerdicts(c.body, "https://app.example.test/x")
		if got[c.verdict] == 0 {
			t.Errorf("missed %q: want %s in %v", c.body, c.verdict, got)
		}
	}
}

func TestWave13AHURLAggregationSecrets(t *testing.T) {
	body := "<script>navigator.bluetooth.requestDevice({})</script>"
	for _, u := range []string{
		"ht\ttp://app.example.test/x",
		" http://app.example.test/x ",
		"http://localhost.evil.test/x",
	} {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) == 0 || !got[0].Loud {
			t.Errorf("want loud for %q: %+v", u, got)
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
