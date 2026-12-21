package usbguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 24 (extra BM): navigator bound by a
// method/constructor/setter parameter, catch or
// for-of/in destructuring, or array destructuring is a
// shadow, not the global (parity with speechguard);
// an alias RHS ending in a single bitwise | replaces
// the USB object, while || / ?? keep it.

func wave24Verdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestWave24FalsePositives(t *testing.T) {
	bodies := []string{
		`<script>class A{m(navigator){navigator.usb.requestDevice({})}}</script>`,
		`<script>class A{constructor(navigator){navigator.usb.getDevices()}}</script>`,
		`<script>class A{#m(navigator){navigator.usb.requestDevice({})}}</script>`,
		`<script>const o={m(navigator){navigator.usb.requestDevice({})}};</script>`,
		`<script>const o={set x(navigator){navigator.usb.requestDevice({})}};</script>`,
		`<script>try{}catch({navigator}){navigator.usb.requestDevice({})}</script>`,
		`<script>try{}catch([navigator]){navigator.usb.requestDevice({})}</script>`,
		`<script>for({navigator} of xs){navigator.usb.requestDevice({})}</script>`,
		`<script>for([navigator] of xs){navigator.usb.requestDevice({})}</script>`,
		`<script>const [navigator]=xs;navigator.usb.requestDevice({})</script>`,
		`<script>const u=navigator.usb|0;u.requestDevice({})</script>`,
		`<script>const u=navigator.usb;const v=u|0;v.requestDevice({})</script>`,
		`<script>const u=navigator.usb&mask;u.requestDevice({})</script>`,
		`<script>const u=cond?fallback:navigator.usb;u.requestDevice({})</script>`,
	}
	for _, body := range bodies {
		if got := wave24Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave24Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
}

func TestWave24TruePositives(t *testing.T) {
	cases := []struct{ body, verdict string }{
		// Control-flow condition is not a parameter list.
		{`<script>if(navigator){navigator.usb.requestDevice({})}</script>`, VerdictRequestDevice},
		{`<script>class A{m(x=navigator){return navigator.usb.getDevices()}}</script>`, VerdictGetDevices},
		{`<script>const u=navigator.usb||fallback;u.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>const u=navigator.usb??fallback;u.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>const u=navigator.usb;const v=u||fallback;v.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>const u=navigator.usb;const v=u??fallback;v.getDevices()</script>`, VerdictGetDevices},
	}
	for _, c := range cases {
		got := wave24Verdicts(c.body, "https://app.example.test/x")
		if got[c.verdict] != 1 {
			t.Errorf("missed/double-counted %q: want exactly 1 %s in %v", c.body, c.verdict, got)
		}
	}
}
