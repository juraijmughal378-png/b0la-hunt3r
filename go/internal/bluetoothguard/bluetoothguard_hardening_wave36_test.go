package bluetoothguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 36 (2026-12-17): raw-text/RCDATA/template
// content is inert text, non-handler on* lookalike
// attributes stay quiet, optional-chain bracket spellings
// and .call spellings count, unicode padding must not
// split aggregation, and secrets never reach output.

func wave36Verdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestWave36InertContentFalsePositives(t *testing.T) {
	bodies := []string{
		`<textarea><script>navigator.bluetooth.requestDevice({})</script></textarea>`,
		`<title><script>navigator.bluetooth.requestDevice({})</script></title>`,
		`<style><script>navigator.bluetooth.requestDevice({})</script></style>`,
		`<template><script>navigator.bluetooth.requestDevice({})</script></template>`,
		`<template><template></template><script>navigator.bluetooth.requestDevice({})</script></template>`,
		`<noscript><script>navigator.bluetooth.requestDevice({})</script></noscript>`,
		`<xmp><script>navigator.bluetooth.requestDevice({})</script></xmp>`,
		`<plaintext><script>navigator.bluetooth.requestDevice({})</script>`,
		`<div once="navigator.bluetooth.requestDevice({})"></div>`,
		`<div online="navigator.bluetooth.requestDevice({})"></div>`,
		`<script>foo.navigator.bluetooth.requestDevice({})</script>`,
		`<script>navigator.bluetooth.requestDevice2({})</script>`,
	}
	for _, body := range bodies {
		if got := wave36Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave36Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
}

func TestWave36TruePositives(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{`<textarea onclick="navigator.bluetooth.requestDevice({})">x</textarea>`, `bluetoothguard_request_device`},
		{`<textarea>x</textarea><script>navigator.bluetooth.requestDevice({})</script>`, `bluetoothguard_request_device`},
		{`<template>x</template><script>navigator.bluetooth.requestDevice({})</script>`, `bluetoothguard_request_device`},
		{`<script src="/x.js" onerror="navigator.bluetooth.requestDevice({})"></script>`, `bluetoothguard_request_device`},
		{`<script>navigator?.['bluetooth']?.['requestDevice']?.({})</script>`, `bluetoothguard_request_device`},
		{`<script>navigator.bluetooth.requestDevice.call(navigator.bluetooth,{})</script>`, `bluetoothguard_request_device`},
		{`<script>window?.navigator?.bluetooth?.requestLEScan?.({})</script>`, `bluetoothguard_le_scan`},
	}
	for _, c := range cases {
		got := wave36Verdicts(c.body, "https://app.example.test/x")
		if got[c.verdict] == 0 {
			t.Errorf("missed %q: want %s in %v", c.body, c.verdict, got)
		}
	}
}

func TestWave36LoopbackAndInsecure(t *testing.T) {
	body := "<script>navigator.bluetooth.requestDevice({})</script>"
	loud := []string{
		"ht\ttp://app.example.test/x",
		" http://app.example.test/x ",
		"http://127.0.0.1@evil.example.test/x",
		"http://0178.0.0.1/x",
	}
	for _, u := range loud {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) == 0 || !got[0].Loud {
			t.Errorf("want loud for %q: %+v", u, got)
		}
	}
	quiet := []string{
		"http://%6cocalhost/x",
		"http://0177.0.0.1/x",
		"http://0x7f.1/x",
		"http://127.0.0.1./x",
	}
	for _, u := range quiet {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) == 0 {
			t.Errorf("want quiet entry for %s", u)
		}
		for _, e := range got {
			if e.Loud {
				t.Errorf("loopback marked loud for %s: %+v", u, e)
			}
		}
	}
}

func TestWave36AggregationUnicodeAndSecrets(t *testing.T) {
	body := "<script>navigator.bluetooth.requestDevice({})</script>"
	got := Analyze([]models.Exchange{
		{IdentityLabel: "alice\u200b", Method: "G\u00a0ET", Status: 200, URL: "https://app.example.test/items/123", ResponseBody: body},
		{IdentityLabel: "\u00a0alice\ufeff", Method: "get", Status: 201, URL: "https://app.example.test/items/456", ResponseBody: body},
	})
	if len(got) != 1 || got[0].Hits != 2 || got[0].Method != "GET" ||
		len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" {
		t.Fatalf("unicode padding split aggregation: %+v", got)
	}
	secret := "0123456789abcdef0123456789abcdef"
	got = Analyze([]models.Exchange{ex(
		"https://app.example.test/reset/"+secret+"?token=SECRETVALUE36", body)})
	if len(got) == 0 {
		t.Fatal("secret-bearing URL not scanned")
	}
	for _, e := range got {
		if strings.Contains(e.Template, secret) ||
			strings.Contains(e.Detail(), secret) ||
			strings.Contains(e.Detail(), "SECRETVALUE36") {
			t.Errorf("secret leaked: template %q detail %q", e.Template, e.Detail())
		}
	}
	// Deterministic under reordering, exact repeat count.
	reps := strings.Repeat(body, 500)
	total := 0
	for _, e := range Analyze([]models.Exchange{ex("https://app.example.test/x", reps)}) {
		total += e.Hits
	}
	if total != 500 {
		t.Errorf("500 repetitions counted %d", total)
	}
}

func TestWave36EmptyMalformedHuge(t *testing.T) {
	for _, body := range []string{"", " ", "<", "<script", "<script>", "<!--", "\x00\xff"} {
		if got := wave36Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("malformed %q flagged: %v", body, got)
		}
	}
	if got := Analyze(nil); len(got) != 0 {
		t.Errorf("nil exchanges: %+v", got)
	}
	body := "<script>navigator.bluetooth.requestDevice({})</script>"
	past := strings.Repeat("a", maxBodyScan) + body
	if got := Analyze([]models.Exchange{ex("https://app.example.test/x", past)}); len(got) != 0 {
		t.Errorf("shape past scan bound flagged: %+v", got)
	}
}
