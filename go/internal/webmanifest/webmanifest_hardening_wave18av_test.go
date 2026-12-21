package webmanifest

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 18 AV: detail-line breakers beyond Cf/ASCII controls
// (U+2028/U+2029/U+0085) must not survive into Template or
// Detail, whether they arrive via the page path or a
// hand-built Entry.
func TestWave18AVDetailBreakers(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a\u2028FAKE/b\u2029c\u0085d",
			`<link rel="manifest" href="http://app.example.test/m.json">`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, bad := range []string{"\u2028", "\u2029", "\u0085"} {
		if strings.Contains(entries[0].Template, bad) ||
			strings.Contains(entries[0].Detail(), bad) {
			t.Fatalf("breaker %q survived: template %q detail %q",
				bad, entries[0].Template, entries[0].Detail())
		}
	}
	e := Entry{Template: "/x\u2028FAKE", Method: "GET\u2029FAKE",
		Verdict: VerdictHTTPLink, Loud: true,
		Identities: []string{"alice\u0085FAKE"}, Hits: 1,
		Statuses: []int{200}, Shapes: []string{"link:http\u2028FAKE"}}
	for _, bad := range []string{"\u2028", "\u2029", "\u0085"} {
		if strings.Contains(e.Detail(), bad) {
			t.Fatalf("manual entry breaker %q in detail %q", bad, e.Detail())
		}
	}
}

// Wave 18 AV: a punycode host and the unicode host it encodes
// are one origin in browsers, so neither spelling of the
// manifest's own host is a cross-origin start_url/scope.
func TestWave18AVPunycodeSameHost(t *testing.T) {
	entries := Analyze([]models.Exchange{
		manifestJSON("https://xn--bcher-kva.example.test/m.json",
			`{"start_url":"https://bücher.example.test/","scope":"https://BÜCHER.example.test/app"}`),
		manifestJSON("https://bücher.example.test/m.json",
			`{"start_url":"https://xn--bcher-kva.example.test/"}`),
	})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("punycode/unicode same host flagged loud: %+v", entries)
		}
	}
	if len(entries) == 0 {
		t.Fatal("same-origin shapes not inventoried")
	}
	// A genuinely different punycode host stays loud.
	entries = Analyze([]models.Exchange{
		manifestJSON("https://xn--bcher-kva.example.test/m.json",
			`{"start_url":"https://xn--mnchen-3ya.example.test/"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginStartURL {
		t.Fatalf("different punycode host: %+v", entries)
	}
}

// Wave 18 AV: a recorded page URL a browser could not have
// loaded (non-http(s) scheme, out-of-range port) invents no
// manifest signal.
func TestWave18AVInvalidPageURLSkipped(t *testing.T) {
	link := `<link rel="manifest" href="http://app.example.test/m.json">`
	for _, u := range []string{
		"https://app.example.test:99999/page",
		"https://app.example.test:65536/page",
		"ws://app.example.test/page",
		"ftp://app.example.test/page",
	} {
		if entries := Analyze([]models.Exchange{page(u, link)}); len(entries) != 0 {
			t.Errorf("invalid page %s: %+v", u, entries)
		}
	}
	if entries := Analyze([]models.Exchange{
		manifestJSON("ws://app.example.test/m.json",
			`{"start_url":"https://other.example.test/"}`),
	}); len(entries) != 0 {
		t.Errorf("ws manifest JSON: %+v", entries)
	}
	// A valid non-default port still inventories.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test:8443/page",
			`<link rel="manifest" href="https://app.example.test:8443/m.json">`),
	})
	if len(entries) != 1 || entries[0].Loud {
		t.Fatalf("valid port page: %+v", entries)
	}
}

// Wave 18 AV: IPv4-mapped loopback is a secure context, so
// an http start_url there is no downgrade; against a public
// page it is cross-origin only, never also http.
func TestWave18AVMappedLoopback(t *testing.T) {
	entries := Analyze([]models.Exchange{
		manifestJSON("https://127.0.0.1/m.json",
			`{"start_url":"http://[::ffff:127.0.0.1]/"}`),
	})
	if len(entries) != 1 || entries[0].Loud {
		t.Fatalf("mapped loopback same host: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		manifestJSON("https://app.example.test/m.json",
			`{"start_url":"http://[::ffff:127.0.0.1]/"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginStartURL {
		t.Fatalf("mapped loopback cross only: %+v", entries)
	}
}

// Wave 18 AV: <link>/<base> inside svg/math foreign content
// are not HTML elements — they neither count as the manifest
// link nor retarget it, and do not block the real link after
// them. At an integration point, after a breakout element,
// or after a self-closed <svg/>, HTML rules apply again.
func TestWave18AVForeignContent(t *testing.T) {
	real := `<link rel="manifest" href="/m.json">`
	inert := []string{
		`<svg><link rel="manifest" href="http://app.example.test/m.json"></svg>` + real,
		`<math><link rel="manifest" href="http://app.example.test/m.json"></math>` + real,
		`<svg><base href="http://other.example.test/"></svg>` + real,
		`<svg><![CDATA[<link rel="manifest" href="http://app.example.test/m.json">]]></svg>` + real,
		`<template><plaintext></template>` + real,
		`<svg><plaintext></svg>` + real,
	}
	for _, body := range inert {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/page", body),
		})
		if len(entries) != 1 || entries[0].Loud ||
			entries[0].Shapes[0] != "link:same-origin" {
			t.Errorf("foreign content %q: %+v", body, entries)
		}
	}
	live := []string{
		`<svg><foreignObject><link rel="manifest" href="http://app.example.test/m.json"></foreignObject></svg>`,
		`<svg><p><link rel="manifest" href="http://app.example.test/m.json">`,
		`<svg/><link rel="manifest" href="http://app.example.test/m.json">`,
		`<math><annotation-xml encoding="text/html"><link rel="manifest" href="http://app.example.test/m.json"></annotation-xml></math>`,
	}
	for _, body := range live {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/page", body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictHTTPLink {
			t.Errorf("integration/breakout %q: %+v", body, entries)
		}
	}
}
