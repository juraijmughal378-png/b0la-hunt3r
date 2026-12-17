package downloadguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave37InertMarkupContexts(t *testing.T) {
	link := `<a href="javascript:alert(1)" download>x</a>`
	inert := []string{
		`<script>const s='` + link + `';</script>`,
		`<style>/* ` + link + ` */</style>`,
		`<textarea>` + link + `</textarea>`,
		`<title>` + link + `</title>`,
		`<template>` + link + `</template>`,
		`<noscript>` + link + `</noscript>`,
		`<xmp>` + link + `</xmp>`,
		`<plaintext>` + link,
		`<div title="` + strings.ReplaceAll(link, `"`, `'`) + `"></div>`,
		`<ax href="javascript:alert(1)" download>x</ax>`,
		`<p>download javascript:alert(1) in prose</p>`,
	}
	for _, body := range inert {
		if got := Analyze([]models.Exchange{page("https://app.example.test/files", body)}); len(got) != 0 {
			t.Errorf("inert %q: %+v", body, got)
		}
	}
	live := `<template><p>x</p></template>` + link
	got := Analyze([]models.Exchange{page("https://app.example.test/files", live)})
	if _, ok := verdicts(got)[VerdictDangerousSchemeDownload]; !ok {
		t.Fatalf("live after template: %+v", got)
	}
}

func TestWave37LoopbackDowngradeNotLoud(t *testing.T) {
	for _, href := range []string{
		"http://localhost:8080/f.zip", "http://localhost./f.zip",
		"http://app.localhost/f.zip", "http://127.1/f.zip",
		"http://0x7f000001/f.zip", "http://[::1]/f.zip",
	} {
		got := Analyze([]models.Exchange{page("https://app.example.test/files",
			`<a href="`+href+`" download>x</a>`)})
		for _, e := range got {
			if e.Loud {
				t.Errorf("loopback %s loud: %+v", href, e)
			}
		}
	}
	got := Analyze([]models.Exchange{page("https://app.example.test/files",
		`<a href="http://cdn.example.test/f.zip" download>x</a>`)})
	if e := verdicts(got)[VerdictDownloadDowngrade]; !e.Loud {
		t.Fatalf("public downgrade: %+v", got)
	}
}

func TestWave37OriginCanonicalisation(t *testing.T) {
	same := []struct{ pageURL, body string }{
		{"https://127.0.0.1/files", `<a href="https://127.1/f.zip" download>x</a>`},
		{"https://app.example.test/files", `<a href="https://app%2eexample%2etest/f.zip" download>x</a>`},
		{"https://app.example.test/files", `<a href="https:cdn.example.test/f.zip" download>x</a>`},
	}
	for _, c := range same {
		got := Analyze([]models.Exchange{page(c.pageURL, c.body)})
		if _, ok := verdicts(got)[VerdictSameOriginDownload]; !ok {
			t.Errorf("same-origin %s %q: %+v", c.pageURL, c.body, got)
		}
	}
	got := Analyze([]models.Exchange{page("https://app.example.test/files",
		`<a href="http:cdn.example.test/f.zip" download>x</a>`)})
	if _, ok := verdicts(got)[VerdictDownloadDowngrade]; !ok {
		t.Fatalf("http:host: %+v", got)
	}
}

func TestWave37AggregationPaddingSecretsDeterminism(t *testing.T) {
	secret := "SECRETWAVE37TOKENVALUE123456"
	body := `<a href="https://user:` + secret + `@cdn.example.test/f.zip?t=` + secret + `" download="SECRETWAVE37.zip">x</a>`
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

func TestWave37EmptyMalformedHugeAndHeaders(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil: %+v", got)
	}
	for _, body := range []string{"", "<a download", `<a href="://bad" download>x</a>`, `<a href="" download>x</a>`} {
		if got := Analyze([]models.Exchange{page("https://app.example.test/files", body)}); len(got) != 0 {
			t.Errorf("malformed %q: %+v", body, got)
		}
	}
	huge := strings.Repeat(`<template><a href="/f.zip" download>x</a></template>`, 3000)
	if got := Analyze([]models.Exchange{page("https://app.example.test/files", huge)}); len(got) != 0 {
		t.Fatalf("huge inert: %+v", got)
	}
	// Content-Type parameters/case still classify; filename never leaks.
	ex := page("https://app.example.test/f.zip", "")
	ex.ResponseHeaders = []models.HeaderRecord{{Name: "Content-Type", Present: true, Value: "Application/ZIP; name=SECRETWAVE37.zip"}}
	got := Analyze([]models.Exchange{ex})
	if len(got) != 1 || got[0].Verdict != VerdictAttachmentNoDisposition || strings.Contains(got[0].Detail(), "SECRETWAVE37") {
		t.Fatalf("headers: %+v", got)
	}
}
