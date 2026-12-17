package locksguard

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
		"Hello <p>navigator.locks.request('x') coordinates</p>",
		"<textarea><script>navigator.locks.request('x')</script></textarea>",
		"<noscript><script>navigator.locks.request('x')</script></noscript>",
		"<template><script>navigator.locks.request('x')</script></template>",
		"<title><script>navigator.locks.request('x')</script></title>",
		"<style><script>navigator.locks.request('x')</script></style>",
		"<xmp><script>navigator.locks.request('x')</script></xmp>",
		`<div once="navigator.locks.request('x')"></div>`,
		`<div oncustom="navigator.locks.request('x')"></div>`,
		"<script>function f(){return /navigator.locks.request(/.test(s)}</script>",
	}
	for _, body := range bodies {
		if got := wave21Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave21Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
	html := ex("https://app.example.test/x", "navigator.locks.request('x') coordinates")
	html.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Type", Present: true, Value: "text/html; charset=utf-8"}}
	if got := Analyze([]models.Exchange{html}); len(got) != 0 {
		t.Errorf("html prose flagged: %+v", got)
	}
}

func TestWave34TruePositives(t *testing.T) {
	cases := []string{
		"<script>navigator?.['locks']?.request('x')</script>",
		"<script>window?.['navigator']?.locks.request('x')</script>",
		"<script>navigator['lo'+'cks'].request('x')</script>",
		"<script>navigator.locks['requ'+'est']('x')</script>",
		"<script>// note\rnavigator.locks.request('x')</script>",
		"<script>function f(){return /x/.test(s)} navigator.locks.request('x')</script>",
		"<script>navigator.lo\\u0063ks.request('x')</script>",
		`text <button onclick="navigator.locks.request('x')">x</button>`,
		"<textarea>note</textarea><script>navigator.locks.request('x')</script>",
	}
	for _, body := range cases {
		if got := wave21Verdicts(body, "https://app.example.test/x"); got["locksguard_request"] == 0 {
			t.Errorf("missed %q: %v", body, got)
		}
	}
	js := ex("https://app.example.test/x.js",
		`const s="<div>hi</div>"; navigator.locks.request('x')`)
	js.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Type", Present: true, Value: "application/javascript"}}
	if got := Analyze([]models.Exchange{js}); len(got) == 0 {
		t.Errorf("javascript body missed: %+v", got)
	}
}

func TestWave34LoopbackExtra(t *testing.T) {
	body := "<script>navigator.locks.request('x')</script>"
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
	body := "<script>navigator.locks.request('x')</script>"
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
		ex("https://app.example.test/a", "<script>navigator.locks.query()</script>"),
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
	for _, body := range []string{"", "   ", "<script>", "<script>navigator.locks.request("} {
		_ = Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
	}
	body := "<script>navigator.locks.request('x')</script>"
	reps := strings.Repeat(body, 500)
	total := 0
	for _, e := range Analyze([]models.Exchange{ex("https://app.example.test/x", reps)}) {
		total += e.Hits
	}
	if total != 500 {
		t.Errorf("500 repetitions counted %d", total)
	}
	got := Analyze([]models.Exchange{ex("https://app.example.test/x",
		"<script>navigator.locks.request('s3cr3t-lock-name')</script>")})
	for _, e := range got {
		if strings.Contains(e.Detail()+strings.Join(e.Shapes, ","), "s3cr3t") {
			t.Errorf("argument leaked: %+v", e)
		}
	}
}
