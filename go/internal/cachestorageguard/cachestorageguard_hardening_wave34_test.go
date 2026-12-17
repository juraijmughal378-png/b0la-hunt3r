package cachestorageguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 34 (2026-12-17): raw-text/template
// content and unknown on* attributes are not executable,
// prose before markup stays prose, optional-chain bracket
// and concatenated bracket spellings count, and a CR
// ends a line comment.

func TestWave34FalsePositives(t *testing.T) {
	bodies := []string{
		"Hello <p>caches.open('v1') stores responses</p>",
		"<textarea><script>caches.open('v1')</script></textarea>",
		"<noscript><script>caches.open('v1')</script></noscript>",
		"<template><script>caches.open('v1')</script></template>",
		"<title><script>caches.open('v1')</script></title>",
		"<style><script>caches.open('v1')</script></style>",
		"<xmp><script>caches.open('v1')</script></xmp>",
		`<div once="caches.open('v1')"></div>`,
		`<div oncustom="caches.open('v1')"></div>`,
		"<script>function f(){return /caches.open(/.test(s)}</script>",
	}
	for _, body := range bodies {
		if got := wave18Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave18Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
	// A recorded HTML content type makes prose prose even
	// without any markup.
	html := ex("https://app.example.test/x", "caches.open('v1') stores responses")
	html.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Type", Present: true, Value: "text/html; charset=utf-8"}}
	if got := Analyze([]models.Exchange{html}); len(got) != 0 {
		t.Errorf("html prose flagged: %+v", got)
	}
}

func TestWave34TruePositives(t *testing.T) {
	cases := []string{
		"<script>caches?.['open']('v1')</script>",
		"<script>window?.['caches']?.open('v1')</script>",
		"<script>caches['op'+'en']('v1')</script>",
		"<script>caches[`op${'en'}`]('v1')</script>",
		"<script>// note\rcaches.open('v1')</script>",
		"<script>function f(){return /x/.test(s)} caches.open('v1')</script>",
		"<script>c\\u0061ches.open('v1')</script>",
		`text <button onclick="caches.open('v1')">x</button>`,
		"<textarea>note</textarea><script>caches.open('v1')</script>",
	}
	for _, body := range cases {
		if got := wave18Verdicts(body, "https://app.example.test/x"); got["cachestorageguard_open"] == 0 {
			t.Errorf("missed %q: %v", body, got)
		}
	}
	// A recorded JavaScript content type makes the whole
	// body a script, markup-looking strings included.
	js := ex("https://app.example.test/x.js",
		`const s="<div>hi</div>"; caches.open('v1')`)
	js.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Type", Present: true, Value: "application/javascript"}}
	if got := Analyze([]models.Exchange{js}); len(got) == 0 {
		t.Errorf("javascript body missed: %+v", got)
	}
}

func TestWave34LoopbackExtra(t *testing.T) {
	body := "<script>caches.open('v1')</script>"
	for _, u := range []string{
		"http://[::ffff:127.0.0.1]/x",
		"http://0177.0.0.1/x",
		"http://0x7f.1/x",
		"http://127.000.0.1/x",
	} {
		for _, e := range Analyze([]models.Exchange{ex(u, body)}) {
			if e.Loud {
				t.Errorf("loopback %s marked loud: %+v", u, e)
			}
		}
	}
	for _, u := range []string{
		"http://127.0.0.1@evil.example.test/x",
		"http://0178.0.0.1/x",
		"http://[::ffff:128.0.0.1]/x",
	} {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) == 0 || !got[0].Loud {
			t.Errorf("want loud for %s: %+v", u, got)
		}
	}
}

func TestWave34AggregationDeterminism(t *testing.T) {
	body := "<script>caches.open('v1')</script>"
	got := Analyze([]models.Exchange{
		{IdentityLabel: "alice\u200b", Method: "GET", Status: 200,
			URL: "https://app.example.test/items/123", ResponseBody: body},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/items/456", ResponseBody: body},
	})
	if len(got) != 1 || len(got[0].Identities) != 1 ||
		got[0].Identities[0] != "alice" || got[0].Hits != 2 {
		t.Fatalf("zero-width split identity: %+v", got)
	}
	a := []models.Exchange{
		ex("https://app.example.test/b", body),
		ex("https://app.example.test/a", "<script>caches.match(r)</script>"),
	}
	b := []models.Exchange{a[1], a[0]}
	if first, second := Analyze(a), Analyze(b); !reflect.DeepEqual(first, second) {
		t.Fatalf("reorder changed output:\n%+v\n%+v", first, second)
	}
}

func TestWave34Boundaries(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil: %+v", got)
	}
	for _, body := range []string{"", "   ", "<script>", "<script>caches.open("} {
		_ = Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
	}
	body := "<script>caches.open('v1')</script>"
	reps := strings.Repeat(body, 500)
	total := 0
	for _, e := range Analyze([]models.Exchange{ex("https://app.example.test/x", reps)}) {
		total += e.Hits
	}
	if total != 500 {
		t.Errorf("500 repetitions counted %d", total)
	}
	// Secret-shaped argument values never reach output.
	got := Analyze([]models.Exchange{ex("https://app.example.test/x",
		"<script>caches.open('s3cr3t-cache-name')</script>")})
	for _, e := range got {
		if strings.Contains(e.Detail()+strings.Join(e.Shapes, ","), "s3cr3t") {
			t.Errorf("argument leaked: %+v", e)
		}
	}
}
