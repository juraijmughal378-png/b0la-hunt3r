package metarefresh

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 39: non-executable meta shapes stay quiet,
// base/loopback spellings judge as a browser resolves them,
// and identity/method padding cannot split or inject.

func TestWave39NonExecutableMetaQuiet(t *testing.T) {
	meta := `<meta http-equiv="refresh" content="0;url=https://evil.example.test/">`
	for name, body := range map[string]string{
		"script string":  `<script>var s = '` + meta + `';</script>`,
		"style":          `<style>/* ` + meta + ` */</style>`,
		"textarea":       `<textarea>` + meta + `</textarea>`,
		"title":          `<title>` + meta + `</title>`,
		"template":       `<template>` + meta + `</template>`,
		"noscript":       `<noscript>` + meta + `</noscript>`,
		"quoted attr":    `<div title="` + meta + `">x</div>`,
		"plaintext":      `<plaintext>` + meta,
		"nested tpl":     `<template><template>` + meta + `</template></template>`,
		"after template": `<template><p>x</p></template>` + meta, // real one: handled below
	} {
		entries := hardAnalyze(body)
		if name == "after template" {
			if _, ok := verdicts(entries)[VerdictCrossOriginTarget]; !ok {
				t.Fatalf("%s: real meta after template missed: %+v", name, entries)
			}
			continue
		}
		if len(entries) != 0 {
			t.Fatalf("%s entries = %+v, want none", name, entries)
		}
	}
}

func TestWave39BaseHrefAndCanonicalHosts(t *testing.T) {
	// A <base href> before the meta retargets a relative
	// refresh cross-origin.
	entries := hardAnalyze(`<base href="https://evil.example.test/">` +
		`<meta http-equiv="refresh" content="5;url=/land?next=SECRET">`)
	if e, ok := verdicts(entries)[VerdictCrossOriginTarget]; !ok || !e.Loud ||
		strings.Contains(e.Detail(), "SECRET") || strings.Contains(e.Detail(), "evil") {
		t.Fatalf("base href entries = %+v", entries)
	}
	// Trailing-dot and WHATWG IPv4 spellings of the page host
	// are same-origin, never loud.
	for _, tc := range [][2]string{
		{"https://app.example.test/landing", "https://app.example.test./home"},
		{"https://127.0.0.1/landing", "https://127.1/home"},
		{"https://127.0.0.1/landing", "https://0x7f000001/home"},
		{"https://[::1]/landing", "https://[0:0:0:0:0:0:0:1]/home"},
	} {
		pageURL, target := tc[0], tc[1]
		entries := Analyze([]models.Exchange{page(pageURL,
			`<meta http-equiv="refresh" content="5;url=`+target+`">`)})
		if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginTarget || entries[0].Loud {
			t.Fatalf("%s -> %s entries = %+v", pageURL, target, entries)
		}
	}
	// Lookalike trailing-dot host stays cross-origin.
	entries = hardAnalyze(`<meta http-equiv="refresh" content="5;url=https://app.example.test.evil.example/">`)
	if _, ok := verdicts(entries)[VerdictCrossOriginTarget]; !ok {
		t.Fatalf("lookalike entries = %+v", entries)
	}
}

func TestWave39SpecialSchemeOpaqueTargets(t *testing.T) {
	// Cross-scheme opaque special-scheme target is an
	// authority in a browser: http page, https:host/path.
	entries := Analyze([]models.Exchange{page("http://app.example.test/landing",
		`<meta http-equiv="refresh" content="5;url=https:evil.example.test/land">`)})
	if _, ok := verdicts(entries)[VerdictCrossOriginTarget]; !ok {
		t.Fatalf("opaque cross-scheme entries = %+v", entries)
	}
	// Same-scheme opaque target is a relative path.
	entries = hardAnalyze(`<meta http-equiv="refresh" content="5;url=https:home">`)
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginTarget {
		t.Fatalf("opaque same-scheme entries = %+v", entries)
	}
}

func TestWave39IdentityMethodPadding(t *testing.T) {
	body := `<meta http-equiv="refresh" content="5;url=/home">`
	entries := Analyze([]models.Exchange{
		{IdentityLabel: " alice ", Method: " get ", Status: 200,
			URL: "https://app.example.test/landing", ResponseBody: body},
		{IdentityLabel: "alice\nFAKE loud line", Method: "G\x00ET", Status: 200,
			URL: "https://app.example.test/landing", ResponseBody: body},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/landing", ResponseBody: body},
	})
	if len(entries) != 1 || entries[0].Hits != 3 || entries[0].Method != "GET" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "\n") {
		t.Fatalf("detail injection: %q", entries[0].Detail())
	}
	again := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/landing", ResponseBody: body},
		{IdentityLabel: " alice ", Method: " get ", Status: 200,
			URL: "https://app.example.test/landing", ResponseBody: body},
		{IdentityLabel: "alice\nFAKE loud line", Method: "G\x00ET", Status: 200,
			URL: "https://app.example.test/landing", ResponseBody: body},
	})
	if !reflect.DeepEqual(entries, again) {
		t.Fatalf("non-deterministic: %+v vs %+v", entries, again)
	}
}

func TestWave39EmptyMalformedHuge(t *testing.T) {
	for _, body := range []string{"", "<meta", "<meta http-equiv=refresh",
		"\x00\xff<meta http-equiv=\"refresh\" content=\"\">",
		strings.Repeat("<meta ", 50000)} {
		_ = hardAnalyze(body) // must not panic or hang
	}
	// Real meta after a huge inert script still flags, and
	// the target never leaks.
	body := "<script>" + strings.Repeat("x", 100000) + "</script>" +
		`<meta http-equiv="refresh" content="0;url=https://evil.example.test/?t=SECRET">`
	entries := hardAnalyze(body)
	if e, ok := verdicts(entries)[VerdictCrossOriginTarget]; !ok ||
		strings.Contains(e.Detail(), "SECRET") {
		t.Fatalf("huge entries = %+v", entries)
	}
}
