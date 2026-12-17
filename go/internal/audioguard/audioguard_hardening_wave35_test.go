package audioguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 35: inert-content false positives,
// bracket-concat/optional-bracket spellings, constructor
// alias tracking precision, prefilter safety.

func wave35Verdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestWave35FalsePositives(t *testing.T) {
	bodies := []string{
		`<textarea><script>new AudioContext()</script></textarea>`,
		`<title><script>new AudioContext()</script></title>`,
		`<template><button onclick="new AudioContext()"></template>`,
		`<noscript><script>new OfflineAudioContext(1,1,1)</script></noscript>`,
		`<plaintext><script>new AudioContext()</script>`,
		`</div onclick="new AudioContext()">`,
		`<div onbanana="new AudioContext()"></div>`,
		`<div title=" onclick=new AudioContext() "></div>`,
		`<script>function f(){return /new AudioContext()/}</script>`,
		"<script><!-- new AudioContext()\n</script>",
		`<script>new AC(); const AC=window.AudioContext;</script>`,
		`<script>let AC=window.AudioContext; AC=makeCtx; new AC()</script>`,
		`<script>const AC=foo.AudioContext; new AC()</script>`,
		`<script>const AC=AudioContext.prototype; new AC()</script>`,
		`<script>class X extends AudioContext {}</script>`,
	}
	for _, body := range bodies {
		if got := wave35Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave35Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
}

func TestWave35TruePositives(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{`<script>new window?.['AudioContext']()</script>`, VerdictContext},
		{`<script>new window['Audio'+'Context']()</script>`, VerdictContext},
		{`<script>new globalThis['Offline'+'AudioContext'](1,1,1)</script>`, VerdictOfflineContext},
		{`<script onload="new AudioContext()"></script>`, VerdictContext},
		{`<button onclick="new &#65;udioContext()">x</button>`, VerdictContext},
		{`<script>const AC=window.AudioContext; new AC()</script>`, VerdictContext},
		{`<script>const AC=webkitAudioContext; const B=AC; new B()</script>`, VerdictContext},
		{`<script>const OC=OfflineAudioContext; Reflect.construct(OC,[])</script>`, VerdictOfflineContext},
		{`<script>let AC; AC ??= AudioContext; new AC()</script>`, VerdictContext},
	}
	for _, c := range cases {
		if got := wave35Verdicts(c.body, "https://app.example.test/x"); got[c.verdict] == 0 {
			t.Errorf("missed %q: want %s in %v", c.body, c.verdict, got)
		}
	}
	got := wave35Verdicts(
		`<script>new AudioContext()</script><template><script>new AudioContext()</script></template>`,
		"https://app.example.test/x")
	if got[VerdictContext] != 1 {
		t.Errorf("hits = %v, want exactly 1", got)
	}
}

func TestWave35LoopbackAndInsecureAlias(t *testing.T) {
	body := `<script>const AC=AudioContext; new AC()</script>`
	for _, u := range []string{
		"http://0177.0.0.1/x", "http://0x7f.1/x", "http://%6cocalhost/x",
	} {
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
	got := Analyze([]models.Exchange{ex("http://app.example.test/x", body)})
	if len(got) != 1 || !got[0].Loud || got[0].Verdict != VerdictInsecureContext {
		t.Errorf("insecure alias = %+v", got)
	}
}

func TestWave35SecretAndAggregation(t *testing.T) {
	const secret = "s3cr3t-sample-rate-xyz"
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice ", Method: " g et ", Status: 200,
			URL:          "https://app.example.test/items/123",
			ResponseBody: `<script>new AudioContext({sampleRate:'` + secret + `'})</script>`},
		{IdentityLabel: "alice\nFAKE", Method: "GET", Status: 201,
			URL:          "https://app.example.test/items/456",
			ResponseBody: `<script>new AudioContext()</script>`},
	})
	if len(got) != 1 || got[0].Hits != 2 || got[0].Method != "GET" {
		t.Fatalf("aggregation = %+v", got)
	}
	if strings.Contains(got[0].Detail(), secret) ||
		strings.Contains(got[0].Detail(), "\nFAKE") {
		t.Errorf("detail leaks: %q", got[0].Detail())
	}
}

func TestWave35BoundariesDeterminism(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Errorf("nil: %+v", got)
	}
	for _, body := range []string{"", "<", "<script", "\xff\xfe<><"} {
		_ = Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
	}
	body := `<script>new AudioContext()</script>`
	huge := strings.Repeat("a", maxBodyScan) + body
	if got := Analyze([]models.Exchange{ex("https://app.example.test/x", huge)}); len(got) != 0 {
		t.Errorf("past bound flagged: %+v", got)
	}
	a := Analyze([]models.Exchange{
		ex("https://app.example.test/b", body),
		ex("https://app.example.test/a", body),
	})
	b := Analyze([]models.Exchange{
		ex("https://app.example.test/a", body),
		ex("https://app.example.test/b", body),
	})
	if len(a) != len(b) || a[0].Template != b[0].Template ||
		a[1].Template != b[1].Template {
		t.Errorf("reorder changed output: %+v vs %+v", a, b)
	}
}
