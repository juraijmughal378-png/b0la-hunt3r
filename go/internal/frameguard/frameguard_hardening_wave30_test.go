package frameguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 30 FP-killer hardening: iframes in inert markup
// contexts, browser origin canonicalisation (aton IPv4,
// IPv6, percent-encoded hosts), loopback mixed framing,
// special-scheme spellings, aggregation and secrets.

func TestWave30InertMarkupContexts(t *testing.T) {
	src := `src="https://widget.example.net/x"`
	inert := []string{
		`<script>const s = "<iframe ` + src + `>";</script>`,
		`<style>/* <iframe ` + src + `> */</style>`,
		`<textarea><iframe ` + src + `></iframe></textarea>`,
		`<title><iframe ` + src + `></iframe></title>`,
		`<template><iframe ` + src + `></iframe></template>`,
		`<template><template><iframe ` + src + `></iframe></template></template>`,
		`<noscript><iframe ` + src + `></iframe></noscript>`,
		`<xmp><iframe ` + src + `></iframe></xmp>`,
		`<plaintext><iframe ` + src + `>`,
		`<div title="<iframe ` + src + `>"></div>`,
		`<svg><iframe ` + src + `></iframe></svg>`,
		`<iframex ` + src + `></iframex>`,
		`<p>framing widget.example.net in prose</p>`,
	}
	for _, body := range inert {
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 0 {
			t.Errorf("inert markup flagged %q: %+v", body, entries)
		}
	}
	// A real frame after an inert context still counts, and
	// an abruptly-closed comment does not swallow it.
	live := []string{
		`<template><p>x</p></template><iframe ` + src + `></iframe>`,
		`<textarea>x</textarea><iframe ` + src + `></iframe>`,
		`<!--><iframe ` + src + `></iframe>`,
		`<!-- note --!><iframe ` + src + `></iframe>`,
		`<svg><foreignObject><iframe ` + src + `></iframe></foreignObject></svg>`,
	}
	for _, body := range live {
		entries := Analyze([]models.Exchange{page(body)})
		if _, ok := verdicts(entries)[VerdictCrossOriginUnsandboxed]; !ok {
			t.Errorf("live frame %q: %+v", body, entries)
		}
	}
}

func TestWave30OriginCanonicalisation(t *testing.T) {
	same := []struct{ pageURL, body string }{
		{"https://127.0.0.1/dashboard", `<iframe src="https://127.1/panel"></iframe>`},
		{"https://127.0.0.1/dashboard", `<iframe src="https://0x7f000001/panel"></iframe>`},
		{"https://[::1]/dashboard", `<iframe src="https://[0:0:0:0:0:0:0:1]/panel"></iframe>`},
		{"https://app.example.test/dashboard", `<iframe src="https://app%2eexample%2etest/panel"></iframe>`},
		// Same-scheme special reference without slashes is a
		// relative path in browsers, not a new host.
		{"https://app.example.test/dashboard", `<iframe src="https:widget.example.net/x"></iframe>`},
	}
	for _, c := range same {
		ex := page(c.body)
		ex.URL = c.pageURL
		entries := Analyze([]models.Exchange{ex})
		for _, e := range entries {
			if e.Loud {
				t.Errorf("same-origin %s %q loud: %+v", c.pageURL, c.body, e)
			}
		}
		if _, ok := verdicts(entries)[VerdictSameOrigin]; !ok {
			t.Errorf("same-origin %s %q: %+v", c.pageURL, c.body, entries)
		}
	}
	// Percent-encoded cross-origin host is still cross-origin,
	// recorded decoded, host only.
	entries := Analyze([]models.Exchange{
		page(`<iframe src="https://widget%2eexample%2enet/x"></iframe>`),
	})
	e, ok := verdicts(entries)[VerdictCrossOriginUnsandboxed]
	if !ok || len(e.Hosts) != 1 || e.Hosts[0] != "widget.example.net" {
		t.Fatalf("percent-encoded cross host: %+v", entries)
	}
	// Different-scheme special reference without slashes does
	// name a host in browsers.
	ex := page(`<iframe src="http:widget.example.net/x" sandbox="allow-scripts"></iframe>`)
	entries = Analyze([]models.Exchange{ex})
	if _, ok := verdicts(entries)[VerdictHTTPFrame]; !ok {
		t.Fatalf("http:host spelling: %+v", entries)
	}
}

func TestWave30LoopbackHTTPFrameNotMixed(t *testing.T) {
	for _, src := range []string{
		"http://localhost:8080/x", "http://127.1/x",
		"http://[::1]/x", "http://app.localhost/x",
	} {
		entries := Analyze([]models.Exchange{
			page(`<iframe src="` + src + `" sandbox="allow-scripts"></iframe>`),
		})
		if _, ok := verdicts(entries)[VerdictHTTPFrame]; ok {
			t.Errorf("loopback http frame %s judged mixed: %+v", src, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page(`<iframe src="http://widget.example.net/x" sandbox="allow-scripts"></iframe>`),
	})
	if _, ok := verdicts(entries)[VerdictHTTPFrame]; !ok {
		t.Fatalf("public http frame not loud: %+v", entries)
	}
}

func TestWave30AggregationPaddingAndSecrets(t *testing.T) {
	secret := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"
	body := `<iframe src="https://user:` + secret + `@widget.example.net/x?t=` + secret + `#` + secret + `"></iframe>`
	exs := []models.Exchange{
		{IdentityLabel: " alice\n", Method: " g e t ", Status: 200,
			URL:          "https://app.example.test/reset/" + secret,
			ResponseBody: body},
		{IdentityLabel: "alice", Method: "GET", Status: 299,
			URL:          "https://app.example.test/reset/" + secret,
			ResponseBody: body},
	}
	got := Analyze(exs)
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 ||
		got[0].Identities[0] != "alice" || got[0].Method != "GET" {
		t.Fatalf("padding split aggregation: %+v", got)
	}
	if strings.Contains(got[0].Detail(), secret) ||
		strings.Contains(got[0].Detail(), "\n") ||
		strings.Contains(got[0].Template, secret) {
		t.Fatalf("secret/newline leaked: %+v detail %q", got[0], got[0].Detail())
	}
	if again := Analyze(exs); !reflect.DeepEqual(got, again) {
		t.Fatalf("non-deterministic: %+v vs %+v", got, again)
	}
}

func TestWave30EmptyMalformedAndSandboxEdges(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil exchanges: %+v", got)
	}
	for _, body := range []string{
		"", "<iframe", `<iframe src="://bad">`,
		`<iframe src="https://widget.example.net/x" sandbox="allow-scripts allow-same-origin allow-scripts"></iframe>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if body == "" || body == "<iframe" || strings.Contains(body, "://bad") {
			if len(entries) != 0 {
				t.Errorf("malformed %q flagged: %+v", body, entries)
			}
		}
	}
	// Escape combo with form-feed separator and upper case.
	entries := Analyze([]models.Exchange{
		page("<iframe src=\"https://widget.example.net/x\" sandbox=\"ALLOW-SCRIPTS\fALLOW-SAME-ORIGIN\"></iframe>"),
	})
	if _, ok := verdicts(entries)[VerdictSandboxEscapeCombo]; !ok {
		t.Fatalf("form-feed sandbox combo: %+v", entries)
	}
	// Huge inert body stays quiet and bounded.
	huge := strings.Repeat(`<template><iframe src="https://widget.example.net/x"></iframe></template>`, 3000)
	if entries := Analyze([]models.Exchange{page(huge)}); len(entries) != 0 {
		t.Fatalf("huge inert body flagged: %+v", entries)
	}
}
