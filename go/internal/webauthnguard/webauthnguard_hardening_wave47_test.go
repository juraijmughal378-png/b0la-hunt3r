package webauthnguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func w47Verdicts(body, rawURL string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(rawURL, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w47Call = "navigator.credentials.create({publicKey:{}})"

// Hardening wave 47 (2026-12-17): script inside
// template/textarea/title/noscript/plaintext is inert,
// non-handler on* attributes do not execute, and abrupt
// comment closes do not swallow the real script.
func TestWave47InertContexts(t *testing.T) {
	inert := []string{
		"<template><script>" + w47Call + "</script></template>",
		"<textarea><script>" + w47Call + "</script></textarea>",
		"<title><script>" + w47Call + "</script></title>",
		"<noscript><script>" + w47Call + "</script></noscript>",
		"<plaintext><script>" + w47Call + "</script>",
		`<div once="` + w47Call + `"></div>`,
		`<div onbanana="` + w47Call + `"></div>`,
		`<div data-onclick="` + w47Call + `"></div>`,
	}
	for _, body := range inert {
		if got := w47Verdicts(body, w24HTTPS); len(got) != 0 {
			t.Errorf("inert context flagged %q: %v", body, got)
		}
	}
	for _, body := range []string{
		"<!--><script>" + w47Call + "</script>",
		"<!-- note --!><script>" + w47Call + "</script>",
		`<button onclick="` + w47Call + `">x</button>`,
	} {
		if got := w47Verdicts(body, w24HTTPS); got[VerdictCreate] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
}

// Lexer: regex literals after keywords are inert,
// division does not swallow a real call, optional-bracket
// and bracket-concat spellings count, and deeply nested
// template literals lex in linear time.
func TestWave47LexerShapes(t *testing.T) {
	inert := []string{
		"<script>function f(){ return /navigator.credentials.create(/; }</script>",
		"<script>const t = typeof /navigator.credentials.create(/;</script>",
	}
	for _, body := range inert {
		if got := w47Verdicts(body, w24HTTPS); len(got) != 0 {
			t.Errorf("regex literal flagged %q: %v", body, got)
		}
	}
	live := []string{
		"<script>let x = 1; x++ / 2; " + w47Call + "</script>",
		"<script>navigator?.['credentials']?.['create']({publicKey:{}})</script>",
		"<script>navigator['cred'+'entials'].create({publicKey:{}})</script>",
		"<script>window['navigator'].credentials.create({publicKey:{}})</script>",
	}
	for _, body := range live {
		if got := w47Verdicts(body, w24HTTPS); got[VerdictCreate] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
	nested := w47Call
	for i := 0; i < 60; i++ {
		nested = "`${" + nested + "}`"
	}
	if got := w47Verdicts("<script>const s = "+nested+";</script>", w24HTTPS); got[VerdictCreate] != 1 {
		t.Errorf("nested template interpolation: %v", got)
	}
}

// Alias tracking is order- and reassignment-aware, a
// locally shadowed navigator/PublicKeyCredential is not
// the platform API, and destructure defaults/chains count.
func TestWave47AliasOrderShadowAndChains(t *testing.T) {
	inert := []string{
		"<script>creds.create({publicKey:{}}); const creds = navigator.credentials;</script>",
		"<script>let creds = navigator.credentials; creds = fake; creds.create({publicKey:{}})</script>",
		"<script>const navigator = {credentials:{create(){}}}; navigator.credentials.create({publicKey:{}})</script>",
		"<script>const PublicKeyCredential = fake; typeof PublicKeyCredential</script>",
		"<script>'PublicKeyCredential' in window.foo</script>",
	}
	for _, body := range inert {
		if got := w47Verdicts(body, w24HTTPS); len(got) != 0 {
			t.Errorf("shadow/order lookalike flagged %q: %v", body, got)
		}
	}
	live := []string{
		"<script>const navigator = fake; window.navigator.credentials.create({publicKey:{}})</script>",
		"<script>const {credentials: creds = null} = navigator; creds.create({publicKey:{}})</script>",
		"<script>const a = navigator.credentials; const b = a; b.create({publicKey:{}})</script>",
		"<script>'PublicKeyCredential' in (window)</script>",
	}
	for _, body := range live {
		got := w47Verdicts(body, w24HTTPS)
		if got[VerdictCreate]+got[VerdictPublicKeyCredential] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
}

// Loopback spellings browsers treat as secure contexts
// stay quiet; lookalike hosts stay loud.
func TestWave47LoopbackSpellings(t *testing.T) {
	body := "<script>" + w47Call + "</script>"
	quiet := []string{
		"http://0177.0.0.1/x",
		"http://[::ffff:127.0.0.1]/x",
		"http://\uff4cocalhost/x",
		"http://app\u3002localhost/x",
	}
	for _, u := range quiet {
		got := w47Verdicts(body, u)
		if got[VerdictCreate] != 1 || got[VerdictInsecureContext] != 0 {
			t.Errorf("loopback %q: %v", u, got)
		}
	}
	for _, u := range []string{
		"http://127.0.0.1.evil.example.test/x",
		"http://localhost.evil.example.test/x",
	} {
		if got := w47Verdicts(body, u); got[VerdictInsecureContext] != 1 {
			t.Errorf("lookalike %q: %v", u, got)
		}
	}
}

// Identity/method padding aggregates, empty identity is
// not listed, and reordering is deterministic.
func TestWave47PaddingAndDeterminism(t *testing.T) {
	body := "<script>" + w47Call + "</script>"
	input := []models.Exchange{
		{IdentityLabel: "alice\nFAKE", Method: " get ", Status: 200,
			URL: w24HTTPS, ResponseBody: body},
		{IdentityLabel: "alice\u200b", Method: "G\u00a0ET", Status: 200,
			URL: w24HTTPS, ResponseBody: body},
		{IdentityLabel: "", Method: "GET", Status: 200,
			URL: w24HTTPS, ResponseBody: body},
	}
	got := Analyze(input)
	if len(got) != 1 || got[0].Hits != 3 ||
		!reflect.DeepEqual(got[0].Identities, []string{"alice"}) ||
		got[0].Method != "GET" || strings.Contains(got[0].Detail(), "\n") {
		t.Fatalf("padding split aggregation: %+v", got)
	}
	reversed := []models.Exchange{input[2], input[1], input[0]}
	if again := Analyze(reversed); !reflect.DeepEqual(again, got) {
		t.Fatalf("reordering changed result:\n%+v\n%+v", again, got)
	}
}
