package sensorguard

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
		`<textarea><script>new Accelerometer()</script></textarea>`,
		`<title><script>new Gyroscope()</script></title>`,
		`<template><button onclick="new Magnetometer()"></template>`,
		`<noscript><script>new AmbientLightSensor()</script></noscript>`,
		`<plaintext><script>new Accelerometer()</script>`,
		`</div onclick="new Accelerometer()">`,
		`<div onbanana="new Gyroscope()"></div>`,
		`<script>function f(){return /new Accelerometer()/}</script>`,
		"<script><!-- new Gyroscope()\n</script>",
		`<script>new A(); const A=window.Accelerometer;</script>`,
		`<script>let A=window.Accelerometer; A=makeSensor; new A()</script>`,
		`<script>const A=foo.Accelerometer; new A()</script>`,
		`<script>const A=Accelerometer.prototype; new A()</script>`,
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
		{`<script>new window?.['Accelerometer']()</script>`, VerdictAccelerometer},
		{`<script>new window['Accelero'+'meter']()</script>`, VerdictAccelerometer},
		{`<script>new globalThis['AmbientLight'+'Sensor']()</script>`, VerdictAmbientLight},
		{`<script onload="new Gyroscope()"></script>`, VerdictGyroscope},
		{`<button onclick="new &#71;yroscope()">x</button>`, VerdictGyroscope},
		{`<script>const A=window.Accelerometer; new A()</script>`, VerdictAccelerometer},
		{`<script>const M=Magnetometer; const B=M; Reflect.construct(B,[])</script>`, VerdictMagnetometer},
		{`<script>let G; G ??= Gyroscope; new G()</script>`, VerdictGyroscope},
	}
	for _, c := range cases {
		if got := wave35Verdicts(c.body, "https://app.example.test/x"); got[c.verdict] == 0 {
			t.Errorf("missed %q: want %s in %v", c.body, c.verdict, got)
		}
	}
	got := wave35Verdicts(
		`<script>new Accelerometer()</script><template><script>new Accelerometer()</script></template>`,
		"https://app.example.test/x")
	if got[VerdictAccelerometer] != 1 {
		t.Errorf("hits = %v, want exactly 1", got)
	}
}

func TestWave35LoopbackAndInsecureAlias(t *testing.T) {
	body := `<script>const A=Accelerometer; new A()</script>`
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
	const secret = "s3cr3t-frequency-xyz"
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice ", Method: " g et ", Status: 200,
			URL:          "https://app.example.test/items/123",
			ResponseBody: `<script>new Accelerometer({frequency:'` + secret + `'})</script>`},
		{IdentityLabel: "alice\nFAKE", Method: "GET", Status: 201,
			URL:          "https://app.example.test/items/456",
			ResponseBody: `<script>new Accelerometer()</script>`},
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
	body := `<script>new Accelerometer()</script>`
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
