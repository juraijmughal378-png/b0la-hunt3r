package webmanifest

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 14 (2026-12-16): adversarial FP/TP/boundary.

func TestHardeningOriginCanonicalisation(t *testing.T) {
	// Default port and trailing dot are the same origin (no FP);
	// a non-default port really is cross-origin (TP stays).
	entries := Analyze([]models.Exchange{
		manifestJSON("https://app.example.test/manifest.json",
			`{"start_url":"https://app.example.test:443/","scope":"https://app.example.test./app/"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOrigin {
		t.Fatalf("default-port/trailing-dot = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		manifestJSON("https://app.example.test/manifest.json",
			`{"start_url":"https://app.example.test:8443/"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginStartURL {
		t.Fatalf("non-default port = %+v", entries)
	}
}

func TestHardeningEntityAndBackslashHrefs(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<link rel="manifest" href="http&#58;//app.example.test/m.json">`),
		page("https://app.example.test/page",
			`<link rel="manifest" href="\\evil.example.test\m.json">`),
	})
	v := verdicts(entries)
	if !v[VerdictHTTPLink].Loud {
		t.Fatalf("entity-encoded http href missed: %+v", entries)
	}
	foundCross := false
	for _, e := range entries {
		for _, s := range e.Shapes {
			if s == "link:cross-origin" {
				foundCross = true
			}
		}
	}
	if !foundCross {
		t.Fatalf("backslash cross-origin href missed: %+v", entries)
	}
}

func TestHardeningInertAndDataAttributeShapes(t *testing.T) {
	for name, body := range map[string]string{
		"comment":  `<!-- <link rel="manifest" href="http://app.example.test/m.json"> -->`,
		"script":   `<script>var s='<link rel="manifest" href="http://app.example.test/m.json">';</script>`,
		"template": `<template><link rel="manifest" href="http://app.example.test/m.json"></template>`,
		"data-rel": `<link data-rel="manifest" rel="stylesheet" href="http://app.example.test/m.json">`,
	} {
		if entries := Analyze([]models.Exchange{page("https://app.example.test/page", body)}); len(entries) != 0 {
			t.Errorf("%s: entries = %+v, want none", name, entries)
		}
	}
	// data-href must not shadow the real href; a quoted ">"
	// earlier in the tag must not truncate it.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<link title="a>b" data-href="https://app.example.test/m.json" rel="manifest" href="http://app.example.test/m.json">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPLink {
		t.Fatalf("data-href/quoted-> = %+v", entries)
	}
}

func TestHardeningManifestJSONFieldShapes(t *testing.T) {
	// Escaped key still a manifest; a non-string start_url must
	// not blind the scope beside it; BOM must not blind either.
	entries := Analyze([]models.Exchange{
		manifestJSON("https://app.example.test/manifest.json",
			"{\"start\\u005furl\":\"https://evil.example.test/\"}"),
		manifestJSON("https://app.example.test/manifest.json",
			`{"start_url":42,"scope":"https://evil.example.test/"}`),
		manifestJSON("https://app.example.test/manifest.json",
			"\ufeff{\"start_url\":\"http://app.example.test/\"}"),
	})
	v := verdicts(entries)
	if !v[VerdictCrossOriginStartURL].Loud || !v[VerdictCrossOriginScope].Loud || !v[VerdictHTTPStartURL].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHardeningDetailControlsAndHuge(t *testing.T) {
	ex := page("https://app.example.test/page",
		`<link rel="manifest" href="http://app.example.test/m.json">`+
			strings.Repeat("x", 1<<20))
	ex.IdentityLabel = "alice\nforged"
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || strings.Contains(entries[0].Detail(), "\nforged") {
		t.Fatalf("entries = %+v detail %q", entries, entries[0].Detail())
	}
}

func TestHardeningScannerBranches(t *testing.T) {
	for name, body := range map[string]string{
		"plaintext":            `<plaintext><link rel="manifest" href="http://app.example.test/m.json">`,
		"unterminated comment": `<!-- <link rel="manifest" href="http://app.example.test/m.json">`,
		"bogus":                `<!doctype html><?pi?><p>x</p>`,
		"title":                `<title><link rel="manifest" href="http://app.example.test/m.json"></title>`,
		"nested template":      `<template><template><link rel="manifest" href="http://app.example.test/m.json"></template></template>`,
	} {
		if entries := Analyze([]models.Exchange{page("https://app.example.test/page", body)}); len(entries) != 0 {
			t.Errorf("%s: %+v", name, entries)
		}
	}
	// First duplicate attribute wins; single quotes and
	// valueless attributes parse.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<link rel='manifest' href='http://app.example.test/m.json' href='https://app.example.test/m.json' crossorigin>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPLink {
		t.Fatalf("duplicate attr = %+v", entries)
	}
}
