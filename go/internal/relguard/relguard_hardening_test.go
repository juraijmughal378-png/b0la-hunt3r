package relguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hardAnalyze(url, body string) []Entry {
	return Analyze([]models.Exchange{page(url, body)})
}

const hardLink = `<link rel="modulepreload" href="http://cdn.example.test/mod.js">`

// A link quoted in a comment, template, textarea or a
// script string loads nothing. Attribute parsing is
// exact: title/data-* lookalikes and duplicate
// attributes (first wins) do not manufacture a preload,
// NBSP does not separate rel tokens, and a duplicated
// rel token is one judgement, not two.
func TestHardeningInertAndAttrParsing(t *testing.T) {
	inert := []string{
		`<!-- ` + hardLink + ` -->`,
		`<template>` + hardLink + `</template>`,
		`<textarea>` + hardLink + `</textarea>`,
		`<script>var s = "` + hardLink + `";</script>`,
		`<link title="rel=modulepreload href=http://cdn.example.test/mod.js" rel="stylesheet" href="/s.css">`,
		`<link data-rel="modulepreload" data-href="http://cdn.example.test/mod.js">`,
		`<link rel="stylesheet" rel="modulepreload" href="http://cdn.example.test/mod.js">`,
		`<link rel="modulepreload" href="https://app.example.test/mod.js" href="http://cdn.example.test/mod.js">`,
		"<link rel=\"modulepreload\u00a0stylesheet\" href=\"http://cdn.example.test/mod.js\">",
		`<link rel="alternate" hreflang="" href="http://fr.example.test/app">`,
	}
	for _, body := range inert {
		entries := hardAnalyze("https://app.example.test/app", body)
		for _, e := range entries {
			if e.Loud {
				t.Fatalf("%q: loud entry %+v", body, e)
			}
		}
		if len(entries) != 0 {
			t.Fatalf("%q: entries = %+v, want none", body, entries)
		}
	}
	// A space-padded as value is not the script keyword
	// (enumerated attribute, no trimming): quiet, not loud.
	entries := hardAnalyze("https://app.example.test/app",
		`<link rel="preload" as=" script " href="http://cdn.example.test/a.js">`)
	if len(entries) != 1 || entries[0].Loud ||
		entries[0].Shapes[0] != "preload:other-as:http:cross-origin" {
		t.Fatalf("padded as entries = %+v, want quiet other-as", entries)
	}
	entries = hardAnalyze("https://app.example.test/app",
		`<link rel="preload preload" as="script" href="http://cdn.example.test/a.js">`)
	if len(entries) != 1 || entries[0].Hits != 1 || !entries[0].Loud {
		t.Fatalf("dup token entries = %+v, want 1 loud hit", entries)
	}
}

// Entity-encoded attributes, a quoted ">" before the
// real attributes, solidus-separated attributes and
// unquoted values are the same link to a browser.
func TestHardeningExecutedSpellings(t *testing.T) {
	live := []string{
		`<link rel="modulepre&#108;oad" href="http&#58;//cdn.example.test/mod.js">`,
		`<link title="a>b" rel="modulepreload" href="http://cdn.example.test/mod.js">`,
		`<link/rel="modulepreload"/href="http://cdn.example.test/mod.js">`,
		`<link rel=modulepreload href=http://cdn.example.test/mod.js>`,
		"<link rel=\"modulepreload\" href=\"ht\ttp://cdn.example.test/mod.js\">",
		`<link rel="modulepreload" href="http:\\cdn.example.test\mod.js">`,
	}
	for _, body := range live {
		entries := hardAnalyze("https://app.example.test/app", body)
		if len(entries) != 1 || entries[0].Verdict != VerdictHTTPCodePreload || !entries[0].Loud {
			t.Fatalf("%q: entries = %+v, want loud http code preload", body, entries)
		}
	}
}

// Origin folding: leading-zero default ports, trailing
// dots, host case and WHATWG IPv4 spellings are the
// same origin; a non-default port is not.
func TestHardeningOriginFolding(t *testing.T) {
	same := []struct{ pageURL, href string }{
		{"https://app.example.test/app", "https://app.example.test:0443"},
		{"https://app.example.test/app", "https://APP.example.test."},
		{"https://127.0.0.1/app", "https://127.1"},
	}
	for _, tc := range same {
		entries := hardAnalyze(tc.pageURL,
			`<link rel="preconnect" href="`+tc.href+`">`)
		if len(entries) != 0 {
			t.Fatalf("href %q: entries = %+v, want none (same origin)", tc.href, entries)
		}
	}
	entries := hardAnalyze("https://app.example.test/app",
		`<link rel="preconnect" href="https://app.example.test:8443">`)
	if len(entries) != 1 || entries[0].Verdict != VerdictResourceHintCrossOrigin {
		t.Fatalf("entries = %+v, want cross-origin hint", entries)
	}
	// Backslash authority is a cross-origin hint.
	entries = hardAnalyze("https://app.example.test/app",
		`<link rel="preconnect" href="\\cdn.example.test">`)
	if len(entries) != 1 || entries[0].Verdict != VerdictResourceHintCrossOrigin {
		t.Fatalf("backslash entries = %+v, want cross-origin hint", entries)
	}
}

// A huge body aggregates exact hits and never leaks the
// href host.
func TestHardeningHuge(t *testing.T) {
	body := strings.Repeat(hardLink, 2000)
	entries := hardAnalyze("https://app.example.test/app", body)
	if len(entries) != 1 || entries[0].Hits != 2000 || !entries[0].Loud {
		t.Fatalf("entries = %+v, want 2000 loud hits", entries)
	}
	if strings.Contains(entries[0].Detail(), "cdn.example") {
		t.Fatalf("detail leaks host: %s", entries[0].Detail())
	}
}
