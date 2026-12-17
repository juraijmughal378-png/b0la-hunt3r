package webgpuguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 37: inert contexts, qualified/escape spellings,
// loopback canonicalisation, aggregation/secrets, bounds.

func TestWave37InertContextsAndLookalikes(t *testing.T) {
	inert := []string{
		`<p>navigator.gpu.requestAdapter()</p>`,
		`<script type="text/plain">navigator.gpu.requestAdapter()</script>`,
		`<script type="application/json">{"x":"navigator.gpu.requestAdapter()"}</script>`,
		`<script>// navigator.gpu.requestAdapter()
		const s="adapter.requestDevice()"; const r=/navigator\.gpu\.requestAdapter\(/;</script>`,
		`<template><script>navigator.gpu.requestAdapter()</script></template>`,
		`<textarea><button onclick="navigator.gpu.requestAdapter()"></button></textarea>`,
		`<style>/* <button onclick="navigator.gpu.requestAdapter()"> */</style>`,
		`<noscript><button onclick="navigator.gpu.requestAdapter()"></button></noscript>`,
		`<script>foo.navigator.gpu.requestAdapter(); navigator.gpu.requestAdapter2();
		navigator.bluetooth.requestDevice(); navigator.requestDevice();
		adapter.requestDevice2(); xgpu.requestAdapter();</script>`,
	}
	for _, body := range inert {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("inert %q flagged: %+v", body, got)
		}
	}
	live := `<template><p>x</p></template><script>navigator.gpu.requestAdapter()</script>`
	if got := Analyze([]models.Exchange{ex("https://app.example.test/x", live)}); len(got) != 1 {
		t.Fatalf("live after template: %+v", got)
	}
}

func TestWave37QualifiedBracketEscapeSpellings(t *testing.T) {
	bodies := []string{
		`<script>window.navigator.gpu.requestAdapter()</script>`,
		`<script>globalThis.navigator['gpu']['requestAdapter']()</script>`,
		`<script>navigator.gpu?.requestAdapter?.()</script>`,
		"<script>\\u006eavigator.gpu.requestAdapter()</script>",
		`<button onclick="navigator.gpu.requestAdapter()">x</button>`,
		"<script>adapter\n.requestDevice()</script>",
		"<script>adapter /*c*/ . requestDevice()</script>",
		`<script>(await getAdapter()).requestDevice()</script>`,
		"<script>const s=`${adapter.requestDevice()}`;</script>",
	}
	for _, body := range bodies {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 1 || got[0].Loud {
			t.Errorf("spelling %q: %+v", body, got)
		}
	}
}

func TestWave37LoopbackSpellingsNotLoud(t *testing.T) {
	body := `<script>navigator.gpu.requestAdapter()</script>`
	for _, u := range []string{
		"http://localhost/x", "http://localhost./x", "http://app.localhost/x",
		"http://127.0.0.1/x", "http://127.1/x", "http://0x7f000001/x",
		"http://2130706433/x", "http://[::1]/x", "http://[0:0:0:0:0:0:0:1]/x",
		"http://%31%32%37.0.0.1/x",
	} {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) != 1 || got[0].Loud {
			t.Errorf("loopback %s: %+v", u, got)
		}
	}
	got := Analyze([]models.Exchange{ex("http://app.example.test/x", body)})
	if len(got) != 1 || !got[0].Loud || got[0].Verdict != VerdictInsecureContext {
		t.Fatalf("public http: %+v", got)
	}
}

func TestWave37AggregationPaddingSecretsDeterminism(t *testing.T) {
	secret := "SECRETWAVE37TOKENVALUE123456"
	body := `<script>navigator.gpu.requestAdapter({label:"` + secret + `"})</script>`
	exs := []models.Exchange{
		{IdentityLabel: " alice\n", Method: " g e t ", Status: 200, URL: "https://app.example.test/reset/" + secret, ResponseBody: body},
		{IdentityLabel: "alice", Method: "GET", Status: 299, URL: "https://app.example.test/reset/" + secret, ResponseBody: body},
	}
	got := Analyze(exs)
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 || got[0].Method != "GET" {
		t.Fatalf("padding split: %+v", got)
	}
	if strings.Contains(got[0].Detail(), secret) || strings.Contains(got[0].Detail(), "\n") {
		t.Fatalf("leak: %q", got[0].Detail())
	}
	if again := Analyze(exs); !reflect.DeepEqual(got, again) {
		t.Fatalf("nondeterministic")
	}
}

func TestWave37EmptyMalformedHuge(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil: %+v", got)
	}
	for _, body := range []string{"", "<script>", "<script>navigator.gpu", "\xff\xfe<script>"} {
		_ = Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
	}
	huge := `<script>` + strings.Repeat("const x=1;", 40000) + `</script>`
	if got := Analyze([]models.Exchange{ex("https://app.example.test/x", huge)}); len(got) != 0 {
		t.Fatalf("huge benign: %+v", got)
	}
	past := strings.Repeat(" ", maxBodyScan) + `<script>navigator.gpu.requestAdapter()</script>`
	if got := Analyze([]models.Exchange{ex("https://app.example.test/x", past)}); len(got) != 0 {
		t.Fatalf("past bound flagged: %+v", got)
	}
}
