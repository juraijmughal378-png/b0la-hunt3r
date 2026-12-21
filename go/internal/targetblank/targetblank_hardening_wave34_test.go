package targetblank

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 34 (2026-12-17): anchors quoted in
// script/style/raw-text or attribute values are not
// markup, <base href> decides relative relations,
// special-scheme slash spellings resolve as browsers
// resolve them, and identity/method padding must not
// split aggregation or inject detail lines.

func TestWave34NonMarkupAnchorsQuiet(t *testing.T) {
	anchor := `<a href="https://evil.example.test/" target="_blank">x</a>`
	for name, body := range map[string]string{
		"script string": `<script>var s='` + anchor + `';</script>`,
		"style":         `<style>/* ` + anchor + ` */</style>`,
		"textarea":      `<textarea>` + anchor + `</textarea>`,
		"title":         `<title>` + anchor + `</title>`,
		"noscript":      `<noscript>` + anchor + `</noscript>`,
		"template":      `<template>` + anchor + `</template>`,
		"xmp":           `<xmp>` + anchor + `</xmp>`,
		"attr value":    `<div title='` + anchor + `'></div>`,
	} {
		if entries := hardAnalyze(body); len(entries) != 0 {
			t.Errorf("%s: non-markup anchor flagged: %+v", name, entries)
		}
	}
	// Control: the same anchor as real markup still flags,
	// including after a script element.
	entries := hardAnalyze(`<script>var x=1;</script>` + anchor)
	if e, ok := verdicts(entries)[VerdictCrossOriginNoRel]; !ok || !e.Loud {
		t.Fatalf("real anchor missed: %+v", entries)
	}
}

func TestWave34BaseHrefRelation(t *testing.T) {
	entries := hardAnalyze(
		`<base href="https://evil.example.test/"><a href="/x" target="_blank">x</a>`)
	if e, ok := verdicts(entries)[VerdictCrossOriginNoRel]; !ok || !e.Loud {
		t.Fatalf("cross-origin base missed: %+v", entries)
	}
	// The first base with an href wins, wherever it sits.
	entries = hardAnalyze(
		`<a href="/x" target="_blank">x</a><base href="https://evil.example.test/">` +
			`<base href="https://app.example.test/">`)
	if _, ok := verdicts(entries)[VerdictCrossOriginNoRel]; !ok {
		t.Fatalf("late first base missed: %+v", entries)
	}
	entries = hardAnalyze(
		`<base href="/sub/"><a href="x" target="_blank">x</a>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginNoRel {
		t.Fatalf("same-origin base: %+v", entries)
	}
	// An absolute href ignores the base.
	entries = hardAnalyze(
		`<base href="https://evil.example.test/">` +
			`<a href="https://app.example.test/x" target="_blank">x</a>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginNoRel {
		t.Fatalf("absolute href with base: %+v", entries)
	}
}

func TestWave34SpecialSchemeSlashes(t *testing.T) {
	for _, href := range []string{
		"///evil.example.test/x",
		// Differing scheme: bare spellings name the
		// authority. Same-scheme bare spellings are
		// relative paths (wave 40).
		"http:evil.example.test/x",
		"http:/evil.example.test/x",
		"https:///evil.example.test/x",
		`/\/evil.example.test/x`,
	} {
		entries := hardAnalyze(`<a href="` + href + `" target="_blank">x</a>`)
		if e, ok := verdicts(entries)[VerdictCrossOriginNoRel]; !ok || !e.Loud {
			t.Errorf("href %q not cross-origin: %+v", href, entries)
		}
	}
	entries := hardAnalyze(`<a href="/local" target="_blank">x</a>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginNoRel {
		t.Fatalf("local control: %+v", entries)
	}
}

func TestWave34AttrTokenisation(t *testing.T) {
	// Browsers recover an attribute glued to the previous
	// quoted value with no separating space.
	entries := hardAnalyze(
		`<a href="https://evil.example.test/"target="_blank">x</a>`)
	if _, ok := verdicts(entries)[VerdictCrossOriginNoRel]; !ok {
		t.Fatalf("no-space attrs missed: %+v", entries)
	}
	entries = hardAnalyze(
		`<a target="_blank"href="https://evil.example.test/">x</a>`)
	if _, ok := verdicts(entries)[VerdictCrossOriginNoRel]; !ok {
		t.Fatalf("no-space attrs (reversed) missed: %+v", entries)
	}
	// Lookalikes inside a quoted title stay inert.
	entries = hardAnalyze(
		`<a title=" href=https://evil.example.test/ target=_blank " href="/home">x</a>`)
	if len(entries) != 0 {
		t.Fatalf("title lookalike flagged: %+v", entries)
	}
}

func TestWave34AggregationNormalisation(t *testing.T) {
	body := `<a href="https://evil.example.test/" target="_blank">x</a>`
	entries := Analyze([]models.Exchange{
		{IdentityLabel: " alice ", Method: " get ", Status: 200,
			URL: "https://app.example.test/%0Afake", ResponseBody: body},
		{IdentityLabel: "alice\nFAKE", Method: "G ET", Status: 201,
			URL: "https://app.example.test/fake", ResponseBody: body},
		{IdentityLabel: "alice\u200b", Method: "GET", Status: 200,
			URL: "https://app.example.test/fake", ResponseBody: body},
	})
	if len(entries) != 1 {
		t.Fatalf("padding split aggregation: %+v", entries)
	}
	e := entries[0]
	if e.Hits != 3 || e.Method != "GET" || len(e.Identities) != 1 ||
		e.Identities[0] != "alice" {
		t.Fatalf("normalisation: %+v", e)
	}
	if strings.ContainsAny(e.Template+e.Detail(), "\n\r") {
		t.Fatalf("control reached template/detail: %q", e.Template)
	}
	a := []models.Exchange{
		page("https://app.example.test/b", body),
		page("https://app.example.test/a", body),
	}
	b := []models.Exchange{a[1], a[0]}
	if first, second := Analyze(a), Analyze(b); !reflect.DeepEqual(first, second) {
		t.Fatalf("reorder changed output:\n%+v\n%+v", first, second)
	}
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil: %+v", got)
	}
}
