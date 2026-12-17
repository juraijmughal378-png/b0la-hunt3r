package iframesandbox

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave37InertMarkupContexts(t *testing.T) {
	src := `src="https://widget.example.test/x"`
	inert := []string{
		`<script>const s="<iframe ` + src + `>";</script>`,
		`<style>/* <iframe ` + src + `> */</style>`,
		`<textarea><iframe ` + src + `></iframe></textarea>`,
		`<title><iframe ` + src + `></iframe></title>`,
		`<template><template><iframe ` + src + `></iframe></template></template>`,
		`<noscript><iframe ` + src + `></iframe></noscript>`,
		`<xmp><iframe ` + src + `></iframe></xmp>`,
		`<plaintext><iframe ` + src + `>`,
		`<div title="<iframe ` + src + `>"></div>`,
		`<iframex ` + src + `></iframex>`,
		`<p>iframe widget.example.test in prose</p>`,
	}
	for _, body := range inert {
		if got := Analyze([]models.Exchange{page("https://app.example.test/home", body)}); len(got) != 0 {
			t.Errorf("inert %q: %+v", body, got)
		}
	}
	for _, body := range []string{
		`<template><p>x</p></template><iframe ` + src + `></iframe>`,
		`<!--><iframe ` + src + `></iframe>`,
		`<!-- note --!><iframe ` + src + `></iframe>`,
	} {
		got := Analyze([]models.Exchange{page("https://app.example.test/home", body)})
		if _, ok := verdicts(got)[VerdictCrossOriginUnsandboxed]; !ok {
			t.Errorf("live %q: %+v", body, got)
		}
	}
}

func TestWave37OriginCanonicalisation(t *testing.T) {
	same := []struct{ pageURL, body string }{
		{"https://127.0.0.1/home", `<iframe src="https://127.1/panel"></iframe>`},
		{"https://127.0.0.1/home", `<iframe src="https://0x7f000001/panel"></iframe>`},
		{"https://[::1]/home", `<iframe src="https://[0:0:0:0:0:0:0:1]/panel"></iframe>`},
		{"https://app.example.test/home", `<iframe src="https://app%2eexample%2etest/panel"></iframe>`},
		{"https://app.example.test/home", `<iframe src="https:widget.example.test/x"></iframe>`},
		{"https://app.example.test/home", `<iframe src="https://app.example.test:0443/panel"></iframe>`},
	}
	for _, c := range same {
		got := Analyze([]models.Exchange{page(c.pageURL, c.body)})
		for _, e := range got {
			if e.Loud {
				t.Errorf("same-origin %s %q loud: %+v", c.pageURL, c.body, e)
			}
		}
		if _, ok := verdicts(got)[VerdictSameOriginUnsandboxed]; !ok {
			t.Errorf("same-origin %s %q: %+v", c.pageURL, c.body, got)
		}
	}
	// Different-scheme special ref without slashes names a host.
	got := Analyze([]models.Exchange{page("https://app.example.test/home",
		`<iframe src="http:widget.example.test/x"></iframe>`)})
	if _, ok := verdicts(got)[VerdictCrossOriginUnsandboxed]; !ok {
		t.Fatalf("http:host: %+v", got)
	}
}

func TestWave37SandboxSpellingsAndSrcdoc(t *testing.T) {
	got := Analyze([]models.Exchange{page("https://app.example.test/home",
		"<iframe src=\"https://widget.example.test/\" sandbox=\"ALLOW-SCRIPTS\fALLOW-SAME-ORIGIN\"></iframe>"+
			`<iframe srcdoc="<p>SECRETWAVE37</p>" sandbox="allow-scripts"></iframe>`+
			`<iframe src="data:text/html,SECRETWAVE37"></iframe>`)})
	by := verdicts(got)
	if e := by[VerdictEscapeCombo]; !e.Loud || e.Hits != 1 {
		t.Fatalf("escape: %+v", got)
	}
	if e := by[VerdictSrcdoc]; e.Hits != 1 {
		t.Fatalf("srcdoc: %+v", got)
	}
	if e := by[VerdictOpaqueUnsandboxed]; !e.Loud || e.Hits != 1 {
		t.Fatalf("opaque: %+v", got)
	}
	for _, e := range got {
		if strings.Contains(e.Detail(), "SECRETWAVE37") {
			t.Fatalf("leak: %q", e.Detail())
		}
	}
}

func TestWave37AggregationPaddingSecretsDeterminism(t *testing.T) {
	secret := "SECRETWAVE37TOKENVALUE123456"
	body := `<iframe src="https://user:` + secret + `@widget.example.test/x?t=` + secret + `"></iframe>`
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

func TestWave37EmptyMalformedHuge(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil: %+v", got)
	}
	for _, body := range []string{"", "<iframe", `<iframe src="://bad">`, `<iframe src="">`} {
		if got := Analyze([]models.Exchange{page("https://app.example.test/home", body)}); len(got) != 0 {
			t.Errorf("malformed %q: %+v", body, got)
		}
	}
	huge := strings.Repeat(`<template><iframe src="https://widget.example.test/x"></iframe></template>`, 3000)
	if got := Analyze([]models.Exchange{page("https://app.example.test/home", huge)}); len(got) != 0 {
		t.Fatalf("huge inert: %+v", got)
	}
}
