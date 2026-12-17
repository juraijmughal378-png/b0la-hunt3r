package deviceguard

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 56: inert-content false positives, qualified /
// bracket-concat / optional-bracket spellings, loopback
// spellings, identity/method padding and Detail-line
// injection, secret non-leakage, determinism and bounded
// handling of malformed/huge inputs.

const wave56Call = `navigator.bluetooth.requestDevice({})`

func wave56Hits(url, body string) int {
	hits := 0
	for _, e := range Analyze([]models.Exchange{page(url, body)}) {
		hits += e.Hits
	}
	return hits
}

// Raw-text/RCDATA/template/noscript content, bogus
// comments and declarations, non-handler on* attributes
// and closing-tag attributes never run; a regex literal
// after a keyword and an Annex B HTML-like comment are
// not code either.
func TestWave56InertContentQuiet(t *testing.T) {
	bodies := []string{
		`<textarea><script>` + wave56Call + `</script></textarea>`,
		`<title><script>` + wave56Call + `</script></title>`,
		`<style><script>` + wave56Call + `</script></style>`,
		`<template><script>` + wave56Call + `</script></template>`,
		`<template><template><script>` + wave56Call + `</script></template></template>`,
		`<noscript><script>` + wave56Call + `</script></noscript>`,
		`<noscript><button onclick="` + wave56Call + `">x</button></noscript>`,
		`<xmp><script>` + wave56Call + `</script></xmp>`,
		`<iframe><script>` + wave56Call + `</script></iframe>`,
		`<plaintext><script>` + wave56Call + `</script>`,
		`<div onbanana="` + wave56Call + `"></div>`,
		`</div onclick="` + wave56Call + `">`,
		`<?php <script>` + wave56Call + `</script> ?>`,
		`<![CDATA[<script>` + wave56Call + `</script>]]>`,
		`<script>function f(){return /` + wave56Call + `/}</script>`,
		`<script>var t = typeof /` + wave56Call + `/;</script>`,
		"<script><!-- " + wave56Call + "\n</script>",
		`<script>var s = "` + wave56Call + `"; /* ` + wave56Call + ` */</script>`,
		`<p title="` + wave56Call + `">prose ` + wave56Call + `</p>`,
		`<template><script>var s="</template>";</script><script>` + wave56Call + `</script></template>`,
		`<template><div title="</template>"></div><script>` + wave56Call + `</script></template>`,
		`<template><textarea></template></textarea><script>` + wave56Call + `</script></template>`,
	}
	for _, body := range bodies {
		if got := wave56Hits("http://app.example.test/x", body); got != 0 {
			t.Errorf("false positive %q: hits=%d", body, got)
		}
	}
	// Real code after inert content still counts, exactly
	// once; a handler on the inert element itself is real.
	body := `<textarea>text</textarea><template><script>` + wave56Call +
		`</script></template><script>` + wave56Call + `</script>`
	if got := wave56Hits("https://app.example.test/x", body); got != 1 {
		t.Errorf("after inert hits=%d, want 1", got)
	}
	body = `<textarea onclick="` + wave56Call + `">text</textarea>`
	if got := wave56Hits("https://app.example.test/x", body); got != 1 {
		t.Errorf("textarea handler hits=%d, want 1", got)
	}
}

// Global-qualified, bracket, concatenated, escaped and
// optional-chained spellings are the same calls;
// lookalikes glued to another object or identifier are
// not.
func TestWave56QualifiedBracketConcatEscapeCount(t *testing.T) {
	bodies := []string{
		`<script>globalThis.navigator.bluetooth.requestDevice({})</script>`,
		`<script>self.navigator.usb.requestDevice({})</script>`,
		`<script>window.navigator.hid.requestDevice({})</script>`,
		`<script>window['navigator'].serial.requestPort()</script>`,
		`<script>globalThis['nav'+'igator']['blue'+'tooth']['request'+'Device']({})</script>`,
		`<script>navigator['blue'+'tooth'].requestDevice({})</script>`,
		`<script>navigator?.['bluetooth']?.['requestDevice']?.({})</script>`,
		`<script>window?.navigator?.geolocation?.getCurrentPosition(f)</script>`,
		`<script>wind\u006fw.navigator.mediaDevices.getUserMedia({})</script>`,
		`<script>navigator /*c*/ . /*c*/ bluetooth /*c*/ . /*c*/ requestDevice({})</script>`,
		`<script onload="` + wave56Call + `"></script>`,
		`<script src="/x.js" onload="` + wave56Call + `"></script>`,
		`<button onclick="navigator&#46;bluetooth&#46;requestDevice({})">x</button>`,
		"<script>var s=`${(()=>{" + wave56Call + "})()}`;</script>",
		"<script>var s=`${/}/.test(x)}`;" + wave56Call + "</script>",
		"<script>var s=`${ {a:'}'} }`;" + wave56Call + "</script>",
	}
	for _, body := range bodies {
		if got := wave56Hits("https://app.example.test/x", body); got != 1 {
			t.Errorf("missed %q: hits=%d, want 1", body, got)
		}
	}
	lookalikes := []string{
		`<script>foo.navigator.bluetooth.requestDevice({})</script>`,
		`<script>globalThis2.navigator.bluetooth.requestDevice({})</script>`,
		`<script>mywindow.navigator.bluetooth.requestDevice({})</script>`,
		`<script>xnavigator.bluetooth.requestDevice({})</script>`,
		`<script>navigator.bluetoothx.requestDevice({})</script>`,
		`<script>navigator.bluetooth.requestDevice2({})</script>`,
		`<script>navigator['blue'+'toothx'].requestDevice({})</script>`,
		`<script>window.foo.navigator.bluetooth.requestDevice({})</script>`,
	}
	for _, body := range lookalikes {
		if got := wave56Hits("https://app.example.test/x", body); got != 0 {
			t.Errorf("lookalike counted %q: hits=%d", body, got)
		}
	}
}

// inet_aton and percent-encoded loopback spellings are
// secure contexts in browsers, so never loud; overflow
// and lookalike hosts stay loud.
func TestWave56LoopbackSpellingsNotLoud(t *testing.T) {
	body := `<script>` + wave56Call + `</script>`
	quiet := []string{
		"http://127.1/x", "http://0x7f000001/x",
		"http://0x7f.0.0.1/x", "http://0177.0.0.1/x",
		"http://2130706433/x", "http://[::ffff:127.0.0.1]/x",
		"http://%31%32%37.0.0.1/x", "http://local%68ost/x",
		"http://0177.1/x",
	}
	for _, u := range quiet {
		entries := Analyze([]models.Exchange{page(u, body)})
		if len(entries) != 1 || entries[0].Loud {
			t.Errorf("%s entries=%+v, want one quiet", u, entries)
		}
	}
	loud := []string{
		"http://0x80000001/x", "http://127.16777216/x",
		"http://256.0.0.1/x", "http://127.0.0.1.example.test/x",
		"http://2130706434.example.test/x",
	}
	for _, u := range loud {
		entries := Analyze([]models.Exchange{page(u, body)})
		if len(entries) != 1 || !entries[0].Loud {
			t.Errorf("%s entries=%+v, want one loud", u, entries)
		}
	}
}

// Padded identity/method spellings aggregate with the
// clean ones, no field can inject a Detail line, and
// secret/ID values from body, query, userinfo and path
// never reach the entry or its Detail.
func TestWave56PaddingInjectionAndSecrets(t *testing.T) {
	const secret = "s3cr3t-device-name-xyz"
	body := `<script>navigator.bluetooth.requestDevice({filters:[{name:'` +
		secret + `'}]})</script>`
	entries := Analyze([]models.Exchange{
		{IdentityLabel: " alice ", Method: " g et ", Status: 200,
			URL:          "https://user:" + secret + "@app.example.test/items/123?token=" + secret,
			ResponseBody: body},
		{IdentityLabel: "alice", Method: "GET", Status: 201,
			URL:          "https://app.example.test/items/456",
			ResponseBody: body},
		{IdentityLabel: "alice\u200b", Method: "get", Status: 200,
			URL:          "https://app.example.test/items/789",
			ResponseBody: body},
		{IdentityLabel: "bob\nFAKE-LINE", Method: "GET\r\nFAKE", Status: 200,
			URL:          "https://app.example.test/items/%0AFAKE-LINE",
			ResponseBody: body},
	})
	// First three aggregate; the fourth has a distinct
	// method/template once padding is folded, but its
	// fields must be single-line.
	var main *Entry
	for i := range entries {
		e := &entries[i]
		if e.Hits == 3 {
			main = e
		}
		if strings.ContainsAny(e.Method+e.Template, "\n\r") ||
			strings.Contains(e.Detail(), "\n") ||
			strings.Contains(e.Detail(), secret) ||
			strings.Contains(e.Template, secret) {
			t.Errorf("leak/injection in %+v detail %q", *e, e.Detail())
		}
		for _, id := range e.Identities {
			if strings.ContainsAny(id, "\n\r") {
				t.Errorf("identity injection %q", id)
			}
		}
	}
	if main == nil || main.Method != "GET" ||
		!reflect.DeepEqual(main.Identities, []string{"alice"}) {
		t.Fatalf("padded spellings did not aggregate: %+v", entries)
	}
	// Token-shaped path segment is folded, not printed.
	entries = Analyze([]models.Exchange{page(
		"https://app.example.test/reset/Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789",
		`<script>`+wave56Call+`</script>`)})
	if len(entries) != 1 ||
		strings.Contains(entries[0].Template, "Ab3dEf6h") {
		t.Fatalf("token segment leaked: %+v", entries)
	}
}

// Empty/malformed inputs are inert, output is
// deterministic under exchange reordering, and huge or
// deeply nested inputs stay bounded (no hang/quadratic).
func TestWave56BoundariesDeterminismHuge(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("Analyze(nil)=%#v", entries)
	}
	for _, body := range []string{
		"", "<", "<script", "\xff\xfe<><", "<textarea",
		"<script>navigator.", "navigator.bluetooth.requestDevice(",
	} {
		_ = Analyze([]models.Exchange{page("https://app.example.test/x", body)})
	}
	body := `<script>` + wave56Call + `</script>`
	a := Analyze([]models.Exchange{
		page("https://app.example.test/zeta", body),
		page("http://app.example.test/alpha", body),
		page("https://app.example.test/alpha", body),
	})
	b := Analyze([]models.Exchange{
		page("https://app.example.test/alpha", body),
		page("http://app.example.test/alpha", body),
		page("https://app.example.test/zeta", body),
	})
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("reorder changed output:\n%+v\n%+v", a, b)
	}
	start := time.Now()
	// Past the scan bound: never flagged.
	huge := strings.Repeat("a", maxBodyScan) + body
	if got := wave56Hits("https://app.example.test/x", huge); got != 0 {
		t.Errorf("past-bound hits=%d", got)
	}
	// Deeply nested template interpolations around a call
	// and many nested templates must not go quadratic.
	nested := "<script>var s=" + strings.Repeat("`${", 8000) +
		wave56Call + strings.Repeat("}`", 8000) + ";</script>"
	_ = wave56Hits("https://app.example.test/x", nested)
	templates := strings.Repeat("<template>", 8000) + body +
		strings.Repeat("</template>", 8000)
	if got := wave56Hits("https://app.example.test/x", templates); got != 0 {
		t.Errorf("nested template hits=%d, want 0", got)
	}
	// Many near-miss prefixes in one bounded body.
	nearMiss := "<script>" + strings.Repeat(
		"navigator.bluetooth.requestDevic({});", 4000) + "</script>"
	if got := wave56Hits("https://app.example.test/x", nearMiss); got != 0 {
		t.Errorf("near-miss hits=%d", got)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("huge inputs took %v", elapsed)
	}
}
