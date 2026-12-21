package sensorguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 16: javascript:/srcdoc execution
// surfaces, missing event-handler attributes, inert
// raw-text nested in template, parenthesised-global
// and destructured constructor aliases.

func wave16Verdicts(body, rawURL string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(rawURL, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const wave16HTTPS = "https://app.example.test/x"

func TestWave16ExecutableSurfaces(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{`<a href="javascript:new Accelerometer()">x</a>`, VerdictAccelerometer},
		{`<a href="JaVaScRiPt:new%20Gyroscope()">x</a>`, VerdictGyroscope},
		{"<a href=\"java\tscript:new Magnetometer()\">x</a>", VerdictMagnetometer},
		{`<form action="javascript:new AmbientLightSensor()"></form>`, VerdictAmbientLight},
		{`<button formaction="javascript:new Accelerometer()">x</button>`, VerdictAccelerometer},
		{`<iframe srcdoc="<script>new Gyroscope()</script>"></iframe>`, VerdictGyroscope},
		{`<iframe src="javascript:new Magnetometer()"></iframe>`, VerdictMagnetometer},
		{`<div ondevicemotion="new Accelerometer()"></div>`, VerdictAccelerometer},
		{`<body ondeviceorientation="new Gyroscope()">`, VerdictGyroscope},
		{`<div onvisibilitychange="new Magnetometer()"></div>`, VerdictMagnetometer},
		// Prefilter: a fully percent-encoded name still
		// carries the javascript: needle.
		{`<a href="javascript:new%20%41ccelerometer()">x</a>`, VerdictAccelerometer},
	}
	for _, c := range cases {
		if got := wave16Verdicts(c.body, wave16HTTPS); got[c.verdict] != 1 {
			t.Errorf("missed %q: want %s x1 in %v", c.body, c.verdict, got)
		}
	}
}

func TestWave16InertSurfaces(t *testing.T) {
	bodies := []string{
		`<div href="javascript:new Accelerometer()"></div>`,
		`<link href="javascript:new Accelerometer()">`,
		`<a href="data:text/html,new Accelerometer()">x</a>`,
		`<a title="javascript:new Accelerometer()">x</a>`,
		`<div srcdoc="<script>new Accelerometer()</script>"></div>`,
		`<iframe srcdoc="new Accelerometer()"></iframe>`,
		`<iframe srcdoc="<p>new Accelerometer()</p>"></iframe>`,
		// A close tag quoted in raw text nested in a
		// template does not end the template.
		`<template><textarea></template><script>new Accelerometer()</script></textarea></template>`,
		`<template><script>const s="</template>";new Accelerometer()</script></template>`,
		`<template><template><script>new Gyroscope()</script></template></template>`,
	}
	for _, body := range bodies {
		if got := wave16Verdicts(body, wave16HTTPS); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave16Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
	// Real code after a template whose raw text quoted
	// the close tag still counts, exactly once.
	got := wave16Verdicts(
		`<template><textarea></template></textarea></template><script>new Accelerometer()</script>`,
		wave16HTTPS)
	if got[VerdictAccelerometer] != 1 {
		t.Errorf("after template: %v", got)
	}
}

func TestWave16AliasShapes(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{`<script>const {Accelerometer:A}=window; new A()</script>`, VerdictAccelerometer},
		{`<script>const {Gyroscope:G,Magnetometer:M}=globalThis; new G(); new M()</script>`, VerdictGyroscope},
		{`<script>let {AmbientLightSensor:A}=self; Reflect.construct(A,[])</script>`, VerdictAmbientLight},
		{`<script>new (window).Accelerometer()</script>`, VerdictAccelerometer},
		{`<script>const A=(window).Gyroscope; new A()</script>`, VerdictGyroscope},
		{`<script>Reflect.construct((Magnetometer),[])</script>`, VerdictMagnetometer},
		{`<script>Reflect.construct((window.AmbientLightSensor),[])</script>`, VerdictAmbientLight},
		{`<script>await window.Reflect.construct(Accelerometer,[])</script>`, VerdictAccelerometer},
	}
	for _, c := range cases {
		if got := wave16Verdicts(c.body, wave16HTTPS); got[c.verdict] == 0 {
			t.Errorf("missed %q: want %s in %v", c.body, c.verdict, got)
		}
	}
	inert := []string{
		`<script>const {Accelerometer:A}=foo; new A()</script>`,
		`<script>const {Accelerometer:A}=window.sensors; new A()</script>`,
		`<script>const {Accelerometer:A=makeSensor}=window; new A()</script>`,
		`<script>new A(); const {Accelerometer:A}=window;</script>`,
		`<script>let {Accelerometer:A}=window; A=makeSensor; new A()</script>`,
		`<script>new (foo).Accelerometer()</script>`,
	}
	for _, body := range inert {
		if got := wave16Verdicts(body, wave16HTTPS); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", body, got)
		}
	}
}

func TestWave16InsecureLoopbackSecret(t *testing.T) {
	body := `<a href="javascript:new Accelerometer()">x</a>`
	if got := wave16Verdicts(body, "http://app.example.test/x"); got[VerdictInsecureContext] != 1 {
		t.Errorf("insecure javascript: URL: %v", got)
	}
	for _, u := range []string{"http://localhost/x", "http://127.0.0.1/x", "https://app.example.test/x"} {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) != 1 || got[0].Loud {
			t.Errorf("quiet %s: %+v", u, got)
		}
	}
	const secret = "s3cr3t-wave16-value"
	got := Analyze([]models.Exchange{{
		IdentityLabel: "alice\nFAKE", Method: "GET", Status: 200,
		URL:          "https://app.example.test/x?token=" + secret,
		ResponseBody: `<a href="javascript:new Accelerometer({frequency:'` + secret + `'})">x</a>`,
	}})
	if len(got) != 1 || strings.Contains(got[0].Detail(), secret) ||
		strings.Contains(got[0].Detail(), "\nFAKE") {
		t.Errorf("secret/aggregation: %+v", got)
	}
}
