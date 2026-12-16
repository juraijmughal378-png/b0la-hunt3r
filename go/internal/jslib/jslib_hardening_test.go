package jslib

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 12 (2026-12-16).

func TestHardeningInertScriptShapes(t *testing.T) {
	for name, body := range map[string]string{
		"comment":       `<!-- <script src="https://cdn.test/jquery-1.0.0.min.js"></script> -->`,
		"textarea":      `<textarea><script src="https://cdn.test/jquery-1.0.0.min.js"></script></textarea>`,
		"template":      `<template><script src="https://cdn.test/jquery-1.0.0.min.js"></script></template>`,
		"data-src":      `<script data-src="https://cdn.test/jquery-1.0.0.min.js"></script>`,
		"non-js type":   `<script type="text/plain" src="https://cdn.test/jquery-1.0.0.min.js"></script>`,
		"importmap":     `<script type="importmap" src="https://cdn.test/jquery-1.0.0.min.js"></script>`,
		"title attr":    `<div title="<script src='https://cdn.test/jquery-1.0.0.min.js'>"></div>`,
		"query mention": `<script src="https://cdn.test/app.js?lib=jquery-1.0.0"></script>`,
		"host mention":  `<script src="https://jquery-1.0.0.cdn.test/app.js"></script>`,
		"prefix name":   `<script src="https://cdn.test/notjquery-1.0.0.min.js"></script>`,
		"data uri":      `<script src="data:text/javascript,jquery-1.0.0"></script>`,
		// First duplicate src wins in a browser.
		"dup src safe first": `<script src="https://cdn.test/jquery-3.7.1.min.js" src="https://cdn.test/jquery-1.0.0.min.js"></script>`,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 1 && name == "dup src safe first" {
			t.Fatalf("%s: entries = %+v", name, entries)
		} else if name != "dup src safe first" && len(entries) != 0 {
			t.Fatalf("%s flagged: %+v", name, entries)
		} else if name == "dup src safe first" && (entries[0].Loud || entries[0].Libraries[0] != "jquery@3.7.1") {
			t.Fatalf("%s: %+v", name, entries)
		}
	}
}

func TestHardeningExecutedScriptShapes(t *testing.T) {
	for name, body := range map[string]string{
		"unquoted":       `<script src=https://cdn.test/jquery-1.0.0.min.js></script>`,
		"entity":         `<script src="https://cdn.test/jquery&#45;1.0.0.min.js"></script>`,
		"percent":        `<script src="https://cdn.test/jquery%2D1.0.0.min.js"></script>`,
		"gt in attr":     `<script data-x="a>b" src="https://cdn.test/jquery-1.0.0.min.js"></script>`,
		"module":         `<script type="module" src="https://cdn.test/jquery-1.0.0.min.js"></script>`,
		"dup src old":    `<script src="https://cdn.test/jquery-1.0.0.min.js" src="https://cdn.test/jquery-3.7.1.min.js"></script>`,
		"backslash":      `<script src="https:\\cdn.test\jquery-1.0.0.min.js"></script>`,
		"tab in scheme":  "<script src=\"ht\ttps://cdn.test/jquery-1.0.0.min.js\"></script>",
		"prerelease":     `<script src="https://cdn.test/jquery-3.5.0-beta.min.js"></script>`,
		"vue prerelease": `<script src="https://cdn.test/vue-2.7.0-rc.1.min.js"></script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 1 || !entries[0].Loud {
			t.Fatalf("%s missed/not loud: %+v", name, entries)
		}
	}
}

func TestHardeningVersionBoundaries(t *testing.T) {
	// Huge components must not overflow to 0 and flag loud.
	body := script("https://cdn.test/jquery-" + strings.Repeat("9", 40) + ".0.0.min.js")
	entries := Analyze([]models.Exchange{page(body)})
	if len(entries) != 1 || entries[0].Loud {
		t.Fatalf("huge version: %+v", entries)
	}
	// Leading zeros compare numerically.
	entries = Analyze([]models.Exchange{page(script("https://cdn.test/jquery-03.05.00.min.js"))})
	if len(entries) != 1 || entries[0].Loud {
		t.Fatalf("leading-zero threshold version loud: %+v", entries)
	}
	// A prerelease of a version above threshold is not the
	// old line.
	entries = Analyze([]models.Exchange{page(script("https://cdn.test/jquery-3.6.0-beta.min.js"))})
	if len(entries) != 1 || entries[0].Loud {
		t.Fatalf("above-threshold prerelease loud: %+v", entries)
	}
	// Unicode/fullwidth lookalike does not match.
	entries = Analyze([]models.Exchange{page(script("https://cdn.test/ｊquery-1.0.0.min.js"))})
	if len(entries) != 0 {
		t.Fatalf("fullwidth flagged: %+v", entries)
	}
}
