package styleguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave37InertContextsAndCSSStrings(t *testing.T) {
	inert := []string{
		`<!-- <style>@import "http://cdn.example.test/x.css";</style> -->`,
		`<script>const s="<style>@import 'http://cdn.example.test/x.css';</style>";</script>`,
		`<template><style>@import "http://cdn.example.test/x.css";</style></template>`,
		`<textarea><style>@import "http://cdn.example.test/x.css";</style></textarea>`,
		`<div title=" style='background:url(http://cdn.example.test/x.png)' "></div>`,
		`<div data-style="background:url(http://cdn.example.test/x.png)"></div>`,
		`<style>a{content:"expression(alert(1)) @import url(http://cdn.example.test/x.css)"}</style>`,
		`<style>/* @import "http://cdn.example.test/x.css"; a{width:expression(x)} */</style>`,
		`<style>a{background:url (http://cdn.example.test/x.png); width:expression (x)}</style>`,
		`<p>@import "http://cdn.example.test/x.css" in prose</p>`,
		`<style>@importx "http://cdn.example.test/x.css"; a{width:myexpression(x)}</style>`,
	}
	for _, body := range inert {
		if got := Analyze([]models.Exchange{page("https://app.example.test/home", body)}); len(got) != 0 {
			t.Errorf("inert %q: %+v", body, got)
		}
	}
	live := `<template><p>x</p></template><style>@import "http://cdn.example.test/x.css";</style>`
	got := Analyze([]models.Exchange{page("https://app.example.test/home", live)})
	if _, ok := verdicts(got)[VerdictHTTPImport]; !ok {
		t.Fatalf("live after template: %+v", got)
	}
}

func TestWave37EscapeAndSpellingShapes(t *testing.T) {
	loud := []string{
		`<style>@\69 mport "http://cdn.example.test/x.css";</style>`,
		`<style>@import"http://cdn.example.test/x.css";</style>`,
		`<style>@import url(http://cdn.example.test/x.css);</style>`,
		`<style>a{width:expr\65 ssion(alert(1))}</style>`,
		`<style>a{background:url(javascript:alert(1))}</style>`,
		`<style>a{background:url("java\73 cript:alert(1)")}</style>`,
		`<div style="background:url(http://cdn.example.test/x.png)"></div>`,
	}
	for _, body := range loud {
		got := Analyze([]models.Exchange{page("https://app.example.test/home", body)})
		found := false
		for _, e := range got {
			if e.Loud || e.Verdict == VerdictHTTPURLInHTTPS {
				found = true
			}
		}
		if !found {
			t.Errorf("spelling %q: %+v", body, got)
		}
	}
}

func TestWave37LoopbackAndOriginCanonicalisation(t *testing.T) {
	for _, ref := range []string{
		"http://localhost:8080/x.css", "http://localhost./x.css",
		"http://app.localhost/x.css", "http://127.1/x.css",
		"http://0x7f000001/x.css", "http://[::1]/x.css",
		"http://[0:0:0:0:0:0:0:1]/x.css",
	} {
		got := Analyze([]models.Exchange{page("https://app.example.test/home",
			`<style>@import "`+ref+`";</style>`)})
		for _, e := range got {
			if e.Loud {
				t.Errorf("loopback import %s loud: %+v", ref, e)
			}
		}
	}
	// Default port same host is same-origin, not cross-origin.
	got := Analyze([]models.Exchange{page("https://app.example.test/home",
		`<style>@import "https://app.example.test:0443/x.css";</style>`)})
	if _, ok := verdicts(got)[VerdictSameOriginImport]; !ok {
		t.Fatalf("default-port import: %+v", got)
	}
	// Percent-encoded same host.
	got = Analyze([]models.Exchange{page("https://app.example.test/home",
		`<style>@import "https://app%2eexample%2etest/x.css";</style>`)})
	if _, ok := verdicts(got)[VerdictSameOriginImport]; !ok {
		t.Fatalf("percent-host import: %+v", got)
	}
}

func TestWave37AggregationPaddingSecretsDeterminism(t *testing.T) {
	secret := "SECRETWAVE37TOKENVALUE123456"
	body := `<style>@import "http://cdn.example.test/x.css?t=` + secret + `";</style>`
	exs := []models.Exchange{
		{IdentityLabel: " alice\nFAKE", Method: " g e t ", Status: 200, URL: "https://app.example.test/reset/" + secret, ResponseBody: body},
		{IdentityLabel: "aliceFAKE", Method: "GET", Status: 299, URL: "https://app.example.test/reset/" + secret, ResponseBody: body},
	}
	got := Analyze(exs)
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 || got[0].Method != "GET" {
		t.Fatalf("padding split: %+v", got)
	}
	if strings.Contains(got[0].Detail(), secret) || strings.Contains(got[0].Detail(), "\n") || strings.Contains(got[0].Template, secret) {
		t.Fatalf("leak: %+v %q", got[0], got[0].Detail())
	}
	if again := Analyze(exs); !reflect.DeepEqual(got, again) {
		t.Fatalf("nondeterministic")
	}
}

func TestWave37EmptyMalformedHugeServedCSS(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil: %+v", got)
	}
	for _, body := range []string{"", "<style>", `<style>@import`, `<style>a{content:"unterminated}</style>`} {
		_ = Analyze([]models.Exchange{page("https://app.example.test/home", body)})
	}
	huge := `<style>` + strings.Repeat(`a{content:"@import http://x"}`, 8000) + `</style>`
	if got := Analyze([]models.Exchange{page("https://app.example.test/home", huge)}); len(got) != 0 {
		t.Fatalf("huge inert strings: %+v", got)
	}
	// Served CSS: string content inert, real import loud.
	// Wave 42: the import must come first; after a style
	// rule it is a dropped late import.
	got := Analyze([]models.Exchange{page("https://app.example.test/x.css",
		`@import "http://cdn.example.test/y.css"; a{content:"expression(x)"}`)})
	if len(got) != 1 || got[0].Verdict != VerdictHTTPImport {
		t.Fatalf("served css: %+v", got)
	}
}
