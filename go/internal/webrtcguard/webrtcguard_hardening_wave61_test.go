package webrtcguard

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 61: only executable code counts. Quoted, commented,
// raw-text, template, noscript, plaintext, non-JS-script and
// src-script shapes are inert; lookalike handlers and
// close-tag handlers never run.
func TestWave61NonExecutableQuiet(t *testing.T) {
	pc := `new RTCPeerConnection()`
	quiet := []string{
		`const s = "new RTCPeerConnection()";`,
		"const s = `new RTCPeerConnection()`;",
		`<p>new RTCPeerConnection() and turn:turn.example.test</p>`,
		`<textarea><script>` + pc + `</script></textarea>`,
		`<title>` + pc + `</title>`,
		`<style>/*` + pc + `*/</style>`,
		`<xmp><script>` + pc + `</script></xmp>`,
		`<template><template><script>` + pc + `</script></template></template>`,
		`<template><textarea></template></textarea><script>` + pc + `</script></template>`,
		`<noscript><script>` + pc + `</script></noscript>`,
		`<plaintext><script>` + pc + `</script>`,
		`<script type="text/plain">` + pc + `</script>`,
		`<script type="importmap">{"imports":{"x":"turn:turn.example.test"}}</script>`,
		`<script src="https://cdn.example.test/x.js">` + pc + `</script>`,
		`<div onbanana="` + pc + `" once="` + pc + `"></div>`,
		`<div></div onclick="` + pc + `">`,
		`const r = /new RTCPeerConnection()/;`,
		`function f(){ return /new RTCPeerConnection()/; }`,
		`const t = typeof /new RTCPeerConnection()/;`,
		"<script><!-- " + pc + "\n</script>",
		"#!/usr/bin/env node\n// " + pc,
	}
	for _, body := range quiet {
		entries := Analyze([]models.Exchange{page(covURL, body)})
		if len(entries) != 0 {
			t.Errorf("quiet body %q entries = %+v, want none", body, entries)
		}
	}
	for _, body := range []string{
		"<script><!-- hide\n" + pc + "\n--></script>",
		"#!/usr/bin/env node\n" + pc,
		`<button onclick="` + pc + `">go</button>`,
		`<a href="javascript:` + pc + `">go</a>`,
		"<script>const x = `${" + pc + "}`;</script>",
	} {
		entries := Analyze([]models.Exchange{page(covURL, body)})
		if _, ok := verdicts(entries)[VerdictPeerConnection]; !ok {
			t.Errorf("live body %q entries = %+v, want peer-connection", body, entries)
		}
	}
	live := `<iframe srcdoc="<script>` + pc + `</script>"></iframe>`
	sandboxed := `<iframe sandbox srcdoc="<script>` + pc + `</script>"></iframe>`
	allowed := `<iframe sandbox="allow-scripts" srcdoc="<script>` + pc + `</script>"></iframe>`
	if entries := Analyze([]models.Exchange{page(covURL, sandboxed)}); len(entries) != 0 {
		t.Errorf("sandboxed srcdoc entries = %+v, want none", entries)
	}
	for _, body := range []string{live, allowed} {
		if _, ok := verdicts(Analyze([]models.Exchange{
			page(covURL, body)}))[VerdictPeerConnection]; !ok {
			t.Errorf("srcdoc %q want peer-connection", body)
		}
	}
}

// Wave 61: real constructor spellings count — qualifiers,
// bracket/concat/optional-chain, unicode escapes, aliases
// (order- and reassignment-checked), destructuring,
// Reflect.construct, .call/.apply, vendor prefixes — while
// member lookalikes and shadowed locals stay quiet.
func TestWave61ConstructorSpellings(t *testing.T) {
	live := []string{
		`new window.RTCPeerConnection()`,
		`new self.RTCPeerConnection()`,
		`new globalThis.RTCPeerConnection()`,
		`new top.RTCPeerConnection()`,
		`new window['RTCPeerConnection']()`,
		`new window['RTC'+'PeerConnection']()`,
		`new window?.RTCPeerConnection()`,
		`new window?.['RTCPeerConnection']()`,
		`new (window.RTCPeerConnection)()`,
		`new RTCPeer\u0043onnection()`,
		`new webkitRTCPeerConnection()`,
		`new mozRTCPeerConnection()`,
		`new window.webkitRTCPeerConnection()`,
		`const PC = RTCPeerConnection; new PC()`,
		`const PC = window.RTCPeerConnection; const Q = PC; new Q()`,
		`const {RTCPeerConnection: PC} = window; new PC()`,
		`const {RTCPeerConnection} = globalThis; new RTCPeerConnection()`,
		`let PC; PC = RTCPeerConnection; new PC()`,
		`Reflect.construct(RTCPeerConnection, [])`,
		`Reflect.construct(window.RTCPeerConnection, [])`,
		`const PC = RTCPeerConnection; Reflect.construct(PC, [])`,
		`RTCPeerConnection.call(null)`,
		`window.RTCPeerConnection.apply(null, [])`,
		`const RTCPeerConnection = class {}; new window.RTCPeerConnection()`,
	}
	for _, body := range live {
		entries := Analyze([]models.Exchange{page(covURL, body)})
		if _, ok := verdicts(entries)[VerdictPeerConnection]; !ok {
			t.Errorf("live body %q entries = %+v, want peer-connection", body, entries)
		}
	}
	quiet := []string{
		`new foo.RTCPeerConnection()`,
		`new RTCPeerConnection2()`,
		`new window.RTCPeerConnection2()`,
		`const x = 'RTCPeerConnection' in window.foo;`,
		`const x = 'RTCPeerConnection' in window;`,
		`const PC = foo.RTCPeerConnection; new PC()`,
		`new PC(); const PC = RTCPeerConnection;`,
		`let PC = RTCPeerConnection; PC = Other; new PC()`,
		`const RTCPeerConnection = class {}; new RTCPeerConnection()`,
		`function f(RTCPeerConnection){ return new RTCPeerConnection(); }`,
		`const RTCPeerConnection = Other; const PC = RTCPeerConnection; new PC()`,
		`Reflect.construct(foo.RTCPeerConnection, [])`,
		`foo.RTCPeerConnection.call(null)`,
	}
	for _, body := range quiet {
		entries := Analyze([]models.Exchange{page(covURL, body)})
		if len(entries) != 0 {
			t.Errorf("quiet body %q entries = %+v, want none", body, entries)
		}
	}
}

// Wave 61: loopback cleartext signalling is local dev, not
// loud, in every browser spelling; public cleartext stays
// loud and userinfo cannot disguise the real host.
func TestWave61LoopbackSignalingQuiet(t *testing.T) {
	for _, host := range []string{
		"127.0.0.1", "127.1", "127.0.0.2", "0x7f000001",
		"2130706433", "0177.0.0.1", "[::1]",
		"[::ffff:127.0.0.1]", "localhost", "localhost.",
		"dev.localhost", "%6cocalhost", "%31%32%37.0.0.1",
	} {
		body := `const signalingUrl = "ws://` + host + `:8080/socket";`
		entries := Analyze([]models.Exchange{page(covURL, body)})
		if len(entries) != 0 {
			t.Errorf("loopback %q entries = %+v, want none", host, entries)
		}
	}
	for _, body := range []string{
		`const signalingUrl = "ws://signal.example.test/socket";`,
		`const signalingUrl = "ws://127.0.0.1@signal.example.test/socket";`,
		`const signalingUrl = "http://signal.example.test/rtc?token=secretvalue";`,
	} {
		entries := Analyze([]models.Exchange{page(covURL, body)})
		e, ok := verdicts(entries)[VerdictCleartextSignaling]
		if !ok || !e.Loud {
			t.Errorf("public body %q entries = %+v, want loud", body, entries)
		}
		if strings.Contains(e.Detail(), "secretvalue") {
			t.Errorf("detail leaks token: %s", e.Detail())
		}
	}
}

// Wave 61: ICE config shapes — concat-spelled URLs,
// computed credential key, userinfo TURN, falsy credential
// quiet — and credential values never leak into output.
func TestWave61ICEShapesAndNoLeak(t *testing.T) {
	loud := []string{
		`const c={iceServers:[{urls:"turn:"+"turn.example.test",credential:"s3cr3tvalue"}]};`,
		`const c={iceServers:[{urls:"turn:turn.example.test",['credential']:"s3cr3tvalue"}]};`,
		`const c={iceServers:[{urls:"turn:user:s3cr3tvalue@turn.example.test"}]};`,
		`const c={iceServers:[{url:"turns:turn.example.test:5349?transport=tcp",credential:token}]};`,
		`const credential="s3cr3tvalue"; const c={iceServers:[{urls:"turn:turn.example.test",credential}]};`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{page(covURL, body)})
		e, ok := verdicts(entries)[VerdictTURNCredentials]
		if !ok || !e.Loud {
			t.Errorf("loud body %q entries = %+v", body, entries)
		}
		if strings.Contains(e.Detail(), "s3cr3tvalue") ||
			strings.Contains(e.Detail(), "turn.example.test") {
			t.Errorf("detail leaks: %s", e.Detail())
		}
	}
	for _, body := range []string{
		`const c={iceServers:[{urls:"turn:turn.example.test",credential:undefined}]};`,
		`const c={iceServers:[{urls:"turn:turn.example.test",credential:null}]};`,
		`const c={iceServers:[{urls:"turn:turn.example.test",username:"u"}]};`,
	} {
		entries := Analyze([]models.Exchange{page(covURL, body)})
		if _, ok := verdicts(entries)[VerdictTURNCredentials]; ok {
			t.Errorf("quiet body %q entries = %+v, want no loud", body, entries)
		}
		if _, ok := verdicts(entries)[VerdictTURNServer]; !ok {
			t.Errorf("quiet body %q entries = %+v, want quiet turn", body, entries)
		}
	}
}

// Wave 61: padded identities/methods aggregate, Detail
// cannot be line-injected, and pathological nesting or
// comment openers stay bounded.
func TestWave61AggregationDeterminismBounds(t *testing.T) {
	body := `new RTCPeerConnection()`
	entries := Analyze([]models.Exchange{
		covExchange(" alice\n ", " get ", 200, covURL, body),
		covExchange("alice", "GET", 200, covURL, body),
		covExchange("alice\u00a0", "G\u200bET", 201,
			"https://app.example.test/call;jsessionid=secretvalue", body),
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		len(entries[0].Identities) != 1 ||
		entries[0].Identities[0] != "alice" {
		t.Fatalf("entries = %+v, want one aggregated alice entry", entries)
	}
	if strings.Contains(entries[0].Detail(), "\n") ||
		strings.Contains(entries[0].Detail(), "secretvalue") {
		t.Fatalf("detail injection/leak: %q", entries[0].Detail())
	}
	nested := "const s = " + strings.Repeat("`${", 4000) + "1" +
		strings.Repeat("}`", 4000) + ";"
	comments := strings.Repeat("/*", 20000) + strings.Repeat("<!--", 20000)
	for _, b := range []string{nested, comments, "", "\x00\xff<", strings.Repeat("a", 300000)} {
		start := time.Now()
		_ = Analyze([]models.Exchange{page(covURL, b)})
		if time.Since(start) > 5*time.Second {
			t.Fatalf("pathological body took too long")
		}
	}
}
