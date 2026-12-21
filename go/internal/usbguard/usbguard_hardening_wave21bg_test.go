package usbguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 21bg (extra): inert-content and
// lookalike-handler false positives, shadowed
// navigator/qualifier, ordered alias tracking
// (reassignment and use-before-assignment stay inert),
// and the executable surfaces speechguard already
// inventories (javascript: URLs, iframe srcdoc,
// bracket-concatenated names, top/parent chains,
// .call/.apply/.bind and Reflect.apply spellings).

func wave21bgVerdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestWave21BGFalsePositives(t *testing.T) {
	bodies := []string{
		`<textarea><script>navigator.usb.requestDevice({})</script></textarea>`,
		`<template><script>navigator.usb.requestDevice({})</script></template>`,
		`<title><script>navigator.usb.requestDevice({})</script></title>`,
		`<style><script>navigator.usb.requestDevice({})</script></style>`,
		`<noscript><script>navigator.usb.requestDevice({})</script></noscript>`,
		`<svg><![CDATA[<script>navigator.usb.requestDevice({})</script>]]></svg>`,
		`<div onbanana="navigator.usb.requestDevice({})">x</div>`,
		`<div once="navigator.usb.requestDevice({})">x</div>`,
		`<div href="javascript:navigator.usb.requestDevice({})">x</div>`,
		`<iframe sandbox srcdoc="<script>navigator.usb.requestDevice({})</script>"></iframe>`,
		`<script>const navigator={usb:{requestDevice(){}}};navigator.usb.requestDevice({})</script>`,
		`<script>function f(navigator){navigator.usb.requestDevice({})}</script>`,
		`<script>const window={navigator:{usb:{requestDevice(){}}}};window.navigator.usb.requestDevice({})</script>`,
		`<script>window={navigator:{usb:{requestDevice(){}}}};window.navigator.usb.requestDevice({})</script>`,
		`<script>let u=navigator.usb;u={requestDevice(){}};u.requestDevice({})</script>`,
		`<script>let u=navigator.usb;u++;u.requestDevice({})</script>`,
		`<script>u.requestDevice({});const u=navigator.usb;</script>`,
		`<script>const {usb}=navigator.foo;usb.requestDevice({})</script>`,
		`<script>const u=navigator.usb&&fallback;u.requestDevice({})</script>`,
		`<script>const u=navigator.usb?fallback:other;u.requestDevice({})</script>`,
		"<script>function f(){return /navigator.usb.requestDevice()/;}</script>",
		"<script><!-- navigator.usb.requestDevice({})\n;</script>",
		`<script>const {requestDevice}=navigator.usb;requestDevice({})</script>`,
	}
	for _, body := range bodies {
		if got := wave21bgVerdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave21bgVerdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
}

func TestWave21BGTruePositives(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{`<script>top.navigator.usb.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>parent.window.navigator.usb.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>window.window.navigator.usb.getDevices()</script>`, VerdictGetDevices},
		{`<script>navigator['us'+'b']['request'+'Device']({})</script>`, VerdictRequestDevice},
		{`<script>navigator?.['usb']?.['requestDevice']?.({})</script>`, VerdictRequestDevice},
		{`<a href="javascript:navigator.usb.requestDevice({})">x</a>`, VerdictRequestDevice},
		{`<form action="javascript:navigator.usb.getDevices()"></form>`, VerdictGetDevices},
		{`<iframe srcdoc="<script>navigator.usb.requestDevice({})</script>"></iframe>`, VerdictRequestDevice},
		{`<iframe sandbox="allow-scripts" srcdoc="<script>navigator.usb.requestDevice({})</script>"></iframe>`, VerdictRequestDevice},
		{`<script>const u=navigator.usb;const v=u;v.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>let a,b;a=b=navigator.usb;a.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>const {usb,other}=navigator;usb.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>const {usb:u={}}=navigator;u.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>let u;({usb:u}=navigator);u.getDevices()</script>`, VerdictGetDevices},
		{`<script>const u=navigator.usb||fallback;u.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>let u=navigator.usb;u??=fallback;u.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>navigator.usb.requestDevice.call(navigator.usb,{})</script>`, VerdictRequestDevice},
		{`<script>const u=navigator.usb;u.getDevices.apply(u,[])</script>`, VerdictGetDevices},
		{`<script>Reflect.apply(navigator.usb.requestDevice,navigator.usb,[{}])</script>`, VerdictRequestDevice},
		{`<script>const u=navigator.usb;Reflect.apply(u.requestDevice,u,[{}])</script>`, VerdictRequestDevice},
		{`<script>dev.transferIn.call(dev,1,64)</script>`, VerdictTransfer},
		{`<script>const navigator=window.navigator;navigator.usb.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>const {navigator}=window;navigator.usb.requestDevice({})</script>`, VerdictRequestDevice},
		{"#!/usr/bin/env node\nnavigator.usb.requestDevice({})", VerdictRequestDevice},
	}
	for _, c := range cases {
		got := wave21bgVerdicts(c.body, "https://app.example.test/x")
		if got[c.verdict] != 1 {
			t.Errorf("missed/double-counted %q: want exactly 1 %s in %v", c.body, c.verdict, got)
		}
	}
	// Direct plus alias use in one snippet: two hits.
	got := wave21bgVerdicts(
		`<script>const u=navigator.usb;navigator.usb.requestDevice({});u.requestDevice({})</script>`,
		"https://app.example.test/x")
	if got[VerdictRequestDevice] != 2 {
		t.Errorf("direct+alias hits: %v", got)
	}
}

func TestWave21BGURLAndAggregation(t *testing.T) {
	body := `<script>navigator.usb.requestDevice({})</script>`
	// WHATWG URL reading: tab inside the scheme and
	// leading C0/space still make an http page loud.
	for _, u := range []string{
		"ht\ttp://app.example.test/x",
		" http://app.example.test/x",
		"\x01http://app.example.test/x",
	} {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) != 1 || !got[0].Loud {
			t.Errorf("want loud for %q: %+v", u, got)
		}
	}
	// Empty identity is dropped; unicode-space method
	// and zero-width label spellings aggregate together.
	got := Analyze([]models.Exchange{
		{IdentityLabel: "  ", Method: "ge\u00a0t", Status: 200, URL: "https://app.example.test/x\u200b/y", ResponseBody: body},
		{IdentityLabel: "al\u200bice", Method: "GET", Status: 200, URL: "https://app.example.test/x/y", ResponseBody: body},
	})
	if len(got) != 1 || got[0].Hits != 2 || got[0].Method != "GET" ||
		got[0].Template != "/x/y" || len(got[0].Identities) != 1 ||
		got[0].Identities[0] != "alice" {
		t.Errorf("aggregation not normalised: %+v", got)
	}
}
