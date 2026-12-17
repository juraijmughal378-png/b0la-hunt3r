package motionguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 32: inert containers, bracket/optional-chain spellings,
// regex literals after keywords, permission references, and
// loopback/secret hygiene.

func w32Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w32HTTPS = "https://app.example.test/x"

func TestWave32InertContainersAndBodyHandler(t *testing.T) {
	inert := []string{
		`<template><script>DeviceMotionEvent</script></template>`,
		`<noscript><script>DeviceMotionEvent</script></noscript>`,
		`<textarea><script>DeviceMotionEvent</script></textarea>`,
		`<title><script>DeviceMotionEvent</script></title>`,
		`<style><script>DeviceMotionEvent</script></style>`,
		`<xmp><script>DeviceMotionEvent</script></xmp>`,
		`<template><button onclick="DeviceMotionEvent.requestPermission()">x</button></template>`,
		`<script type="importmap">{"imports":{"x":"DeviceMotionEvent"}}</script>`,
		`<script type="speculationrules">{"x":"DeviceMotionEvent"}</script>`,
		`<div ondevicemotion="f()">x</div>`,
		`<!-- <script>DeviceMotionEvent</script> -->`,
	}
	for _, body := range inert {
		if got := w32Verdicts(body, w32HTTPS); len(got) != 0 {
			t.Errorf("inert flagged %q: %v", body, got)
		}
	}
	// Window handler content attributes on body register the handler.
	if got := w32Verdicts(`<body ondevicemotion="f()">x</body>`, w32HTTPS); got[VerdictMotionEvent] != 1 {
		t.Errorf("body ondevicemotion: %v", got)
	}
	if got := w32Verdicts(`<body ondeviceorientationabsolute="f()">x</body>`, w32HTTPS); got[VerdictOrientationEvent] != 1 {
		t.Errorf("body ondeviceorientationabsolute: %v", got)
	}
}

func TestWave32BracketOptionalAndEventSpellings(t *testing.T) {
	motion := []string{
		`<script>window?.['DeviceMotionEvent']</script>`,
		`<script>globalThis?.["DeviceMotionEvent"]</script>`,
		`<script>window?.['addEventListener']('devicemotion', f)</script>`,
		`<script>addEventListener(('device' + 'motion'), f)</script>`,
		"<script>addEventListener(`devicemotion`, f)</script>",
		`<script>addEventListener('\x64evicemotion', f)</script>`,
		`<script>window['ondevicemotion'] = f</script>`,
	}
	for _, body := range motion {
		if got := w32Verdicts(body, w32HTTPS); got[VerdictMotionEvent] != 1 {
			t.Errorf("motion spelling %q: %v", body, got)
		}
	}
	perm := []string{
		`<script>DeviceMotionEvent?.['requestPermission']?.()</script>`,
		`<script>window?.DeviceOrientationEvent?.requestPermission()</script>`,
	}
	for _, body := range perm {
		if got := w32Verdicts(body, w32HTTPS); got[VerdictPermission] != 1 {
			t.Errorf("permission spelling %q: %v", body, got)
		}
	}
}

func TestWave32RegexAfterKeywordsInert(t *testing.T) {
	inert := []string{
		`<script>function f(){ return /DeviceMotionEvent/.test(s); }</script>`,
		`<script>typeof /DeviceMotionEvent/</script>`,
		`<script>switch(x){ case /devicemotion/: break; }</script>`,
		`<script>const ok = /DeviceOrientationEvent/.test(s);</script>`,
	}
	for _, body := range inert {
		if got := w32Verdicts(body, w32HTTPS); len(got) != 0 {
			t.Errorf("regex literal flagged %q: %v", body, got)
		}
	}
	// Division does not hide a real reference after it.
	if got := w32Verdicts(`<script>const q = total / 2; DeviceMotionEvent;</script>`, w32HTTPS); got[VerdictMotionEvent] != 1 {
		t.Errorf("division then reference: %v", got)
	}
}

func TestWave32PermissionReferenceAndLookalikes(t *testing.T) {
	// A feature-check reference (no call) is the permission shape.
	if got := w32Verdicts(`<script>if (DeviceMotionEvent.requestPermission) {}</script>`, w32HTTPS); got[VerdictPermission] != 1 {
		t.Errorf("permission reference: %v", got)
	}
	inert := []string{
		`<script>DeviceMotionEvent.requestPermission2()</script>`,
		`<script>foo.DeviceMotionEvent.requestPermission()</script>`,
		`<script>myDeviceMotionEvent.requestPermission()</script>`,
		`<script>DeviceMotionEvent2.requestPermission()</script>`,
	}
	for _, body := range inert {
		if got := w32Verdicts(body, w32HTTPS); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", body, got)
		}
	}
}

func TestWave32LoopbackSecretDeterminism(t *testing.T) {
	body := `<script>DeviceMotionEvent</script>`
	if got := w32Verdicts(body, "http://[::ffff:127.0.0.1]/x"); got[VerdictMotionEvent] != 1 || got[VerdictInsecureContext] != 0 {
		t.Errorf("mapped loopback loud: %v", got)
	}
	if got := w32Verdicts(body, "http://[::ffff:8.8.8.8]/x"); got[VerdictInsecureContext] != 1 {
		t.Errorf("mapped public not loud: %v", got)
	}
	entries := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " get\n", Status: 200,
			URL: "https://user:secretpw@app.example.test/x%0aforged?token=secretpw", ResponseBody: body},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/xforged", ResponseBody: body},
	})
	if len(entries) != 1 || entries[0].Hits != 2 || len(entries[0].Identities) != 1 ||
		strings.Contains(entries[0].Detail(), "secretpw") ||
		strings.Contains(entries[0].Detail(), "\n") {
		t.Fatalf("hygiene/aggregation: %+v", entries)
	}
	if got := Analyze(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil = %#v", got)
	}
	input := []models.Exchange{ex(w32HTTPS, body), ex("https://app.example.test/y", body)}
	if !reflect.DeepEqual(Analyze(input), Analyze([]models.Exchange{input[1], input[0]})) {
		t.Fatal("order-dependent output")
	}
}
