package sri

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const validIntegrityAttr = "sha384-AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v"

// Hardening wave 10 (2026-12-16): markup a browser does not
// load — comments, data-* lookalikes, non-JS script types,
// fake tags in script strings / textarea / template, a
// duplicate src the browser ignores (first wins), a rel
// token that merely contains "stylesheet" — must not flag.
func TestHardeningInertMarkup(t *testing.T) {
	bodies := []string{
		`<!-- <script src="https://cdn.example.net/x.js"></script> -->`,
		`<script data-src="https://cdn.example.net/x.js"></script>`,
		`<script type="text/plain" src="https://cdn.example.net/x.js"></script>`,
		`<script>var s = "<script src='https://cdn.example.net/x.js'>";</script>`,
		`<textarea><script src="https://cdn.example.net/x.js"></script></textarea>`,
		`<template><script src="https://cdn.example.net/x.js"></script></template>`,
		`<script src="/app.js" src="https://cdn.example.net/x.js"></script>`,
		`<link rel="notstylesheet" href="https://cdn.example.net/a.css">`,
		"<link rel=\"style\u00a0sheet\" href=\"https://cdn.example.net/a.css\">",
		`<link rel="alternate stylesheet" href="https://cdn.example.net/a.css">`,
		`<script src="https://app.example.test:443/x.js"></script>`,
		`<script src="https://app.example.test./x.js"></script>`,
	}
	for _, body := range bodies {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Fatalf("inert markup flagged %q: %+v", body, entries)
		}
	}
}

// Spellings a browser does load: unquoted and entity-encoded
// src, a quoted '>' before src, backslash and tab-cleaned
// authorities, and a relative src a <base> sends cross-origin.
func TestHardeningLoadedSpellings(t *testing.T) {
	bodies := []string{
		`<script src=https://cdn.example.net/x.js></script>`,
		`<script src="https:&#47;&#47;cdn.example.net/x.js"></script>`,
		`<script data-note="a>b" src="https://cdn.example.net/x.js"></script>`,
		`<script src="https:\\cdn.example.net\x.js"></script>`,
		"<script src=\"ht\ttps://cdn.example.net/x.js\"></script>",
		`<base href="https://cdn.example.net/"><script src="x.js"></script>`,
		`<script src="https://app.example.test:8443/x.js"></script>`,
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictScriptNoIntegrity || !entries[0].Loud {
			t.Fatalf("loaded spelling missed %q: %+v", body, entries)
		}
	}
	// A same-origin base keeps a relative script same-origin.
	entries := Analyze([]models.Exchange{page(
		`<base href="https://app.example.test/static/"><script src="x.js"></script>`)})
	if len(entries) != 0 {
		t.Fatalf("same-origin base flagged: %+v", entries)
	}
}

// Integrity metadata a browser cannot use — empty, unknown
// algorithm, wrong digest length, a data-integrity lookalike
// — is no integrity. (Corrects the sha384-abc pin: a 2-byte
// "sha384" digest enforces nothing.)
func TestHardeningIntegrityValidity(t *testing.T) {
	for _, attr := range []string{
		`integrity=""`, `integrity="md5-AAAA"`, `integrity="sha384-abc"`,
		`data-integrity="` + validIntegrityAttr + `"`,
	} {
		entries := Analyze([]models.Exchange{page(
			`<script src="https://cdn.example.net/x.js" ` + attr + `></script>`)})
		if len(entries) != 1 || entries[0].Verdict != VerdictScriptNoIntegrity {
			t.Fatalf("%s counted as integrity: %+v", attr, entries)
		}
	}
	entries := Analyze([]models.Exchange{page(
		`<script src="https://cdn.example.net/x.js" integrity="` + validIntegrityAttr + `" crossorigin="anonymous"></script>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictIntegrityObserved {
		t.Fatalf("valid integrity: %+v", entries)
	}
}

// Mixed content beyond src=: srcset candidates and video
// posters load over http too. An oversized host is labelled,
// never echoed whole into a report.
func TestHardeningMixedAndHuge(t *testing.T) {
	entries := Analyze([]models.Exchange{page(
		`<img srcset="http://img.example.net/a.png 1x, https://img.example.net/b.png 2x">` +
			`<video poster="http://img.example.net/p.png"></video>`)})
	by := verdicts(entries)
	if _, ok := by[VerdictMixedPassive]; !ok {
		t.Fatalf("srcset/poster mixed missed: %+v", entries)
	}
	hugeHost := strings.Repeat("a", 300) + ".example.net"
	entries = Analyze([]models.Exchange{page(
		`<script src="https://` + hugeHost + `/x.js"></script>` + strings.Repeat("<p>héllo</p>", 20000))})
	if len(entries) != 1 || strings.Contains(entries[0].Detail(), hugeHost) {
		t.Fatalf("oversized host echoed: %+v", entries)
	}
}
