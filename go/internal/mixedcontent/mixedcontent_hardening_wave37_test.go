package mixedcontent

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave37InertMarkupContexts(t *testing.T) {
	inert := []string{
		`<script>const s="<img src='http://cdn.example.test/x.png'>";</script>`,
		`<style>/* <script src="http://cdn.example.test/x.js"></script> */</style>`,
		`<textarea><script src="http://cdn.example.test/x.js"></script></textarea>`,
		`<title><img src="http://cdn.example.test/x.png"></title>`,
		`<template><script src="http://cdn.example.test/x.js"></script></template>`,
		`<noscript><img src="http://cdn.example.test/x.png"></noscript>`,
		`<xmp><img src="http://cdn.example.test/x.png"></xmp>`,
		`<plaintext><img src="http://cdn.example.test/x.png">`,
		`<div title="<img src='http://cdn.example.test/x.png'>"></div>`,
		`<imgx src="http://cdn.example.test/x.png">`,
		`<p>http://cdn.example.test/x.png in prose</p>`,
	}
	for _, body := range inert {
		if got := Analyze([]models.Exchange{page("https://app.example.test/home", body)}); len(got) != 0 {
			t.Errorf("inert %q: %+v", body, got)
		}
	}
	live := `<template><p>x</p></template><script src="http://cdn.example.test/x.js"></script>`
	got := Analyze([]models.Exchange{page("https://app.example.test/home", live)})
	if _, ok := verdicts(got)[VerdictActiveHTTP]; !ok {
		t.Fatalf("live after template: %+v", got)
	}
}

func TestWave37LoopbackHTTPNotLoud(t *testing.T) {
	for _, src := range []string{
		"http://localhost:8080/x.js", "http://localhost./x.js",
		"http://app.localhost/x.js", "http://127.1/x.js",
		"http://0x7f000001/x.js", "http://[::1]/x.js",
		"http://[0:0:0:0:0:0:0:1]/x.js",
	} {
		got := Analyze([]models.Exchange{page("https://app.example.test/home",
			`<script src="`+src+`"></script>`)})
		for _, e := range got {
			if e.Loud {
				t.Errorf("loopback %s loud: %+v", src, e)
			}
		}
	}
	got := Analyze([]models.Exchange{page("https://app.example.test/home",
		`<script src="http://cdn.example.test/x.js"></script>`)})
	if e := verdicts(got)[VerdictActiveHTTP]; !e.Loud {
		t.Fatalf("public http: %+v", got)
	}
}

func TestWave37OriginCanonicalisation(t *testing.T) {
	same := []struct{ pageURL, body string }{
		{"https://127.0.0.1/home", `<script src="https://127.1/x.js"></script>`},
		{"https://app.example.test/home", `<script src="https://app%2eexample%2etest/x.js"></script>`},
		{"https://app.example.test/home", `<script src="https:cdn.example.test/x.js"></script>`},
	}
	for _, c := range same {
		got := Analyze([]models.Exchange{page(c.pageURL, c.body)})
		e, ok := verdicts(got)[VerdictHTTPSSubresource]
		if !ok || len(e.Shapes) != 1 || !strings.HasSuffix(e.Shapes[0], ":same-origin") {
			t.Errorf("same-origin %s %q: %+v", c.pageURL, c.body, got)
		}
	}
	got := Analyze([]models.Exchange{page("https://app.example.test/home",
		`<script src="http:cdn.example.test/x.js"></script>`)})
	if _, ok := verdicts(got)[VerdictActiveHTTP]; !ok {
		t.Fatalf("http:host: %+v", got)
	}
}

func TestWave37AggregationPaddingSecretsDeterminism(t *testing.T) {
	secret := "SECRETWAVE37TOKENVALUE123456"
	body := `<script src="http://user:` + secret + `@cdn.example.test/x.js?t=` + secret + `"></script>`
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
	for _, body := range []string{"", "<script", `<script src="://bad">`, `<img src="">`} {
		if got := Analyze([]models.Exchange{page("https://app.example.test/home", body)}); len(got) != 0 {
			t.Errorf("malformed %q: %+v", body, got)
		}
	}
	huge := strings.Repeat(`<template><img src="http://cdn.example.test/x.png"></template>`, 3000)
	if got := Analyze([]models.Exchange{page("https://app.example.test/home", huge)}); len(got) != 0 {
		t.Fatalf("huge inert: %+v", got)
	}
}
