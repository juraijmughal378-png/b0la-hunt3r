package deviceguard

import (
	"strings"
	"testing"
)

// Wave 44 second pass: qualifier spellings the prefilter
// used to skip, parenthesised segments, frame/opener/
// defaultView references, tagged templates and
// Reflect.apply.
func TestWave44QualifierAndInvocationSpellings(t *testing.T) {
	for _, body := range []string{
		`top['nav'+'igator'].bluetooth.requestDevice();`,
		`parent['nav'+'igator'].usb.requestDevice();`,
		`top['\x6eavigator'].hid.requestDevice();`,
		`frames.navigator.bluetooth.requestDevice();`,
		`frames[0].navigator.usb.requestDevice();`,
		`window.frames[1].navigator.hid.requestDevice();`,
		`opener.navigator.serial.requestPort();`,
		`document.defaultView.navigator.bluetooth.requestDevice();`,
		`window.document.defaultView.navigator.usb.requestDevice();`,
		`(navigator.bluetooth).requestDevice();`,
		`((navigator)).bluetooth.requestDevice();`,
		`navigator[('bluetooth')].requestDevice();`,
		"navigator[`blue${'tooth'}`].requestDevice();",
		`navigator['\142luetooth'].requestDevice();`,
		"navigator.geolocation.getCurrentPosition`x`;",
		`Reflect.apply(navigator.bluetooth.requestDevice, navigator.bluetooth, []);`,
		`window.Reflect.apply(navigator.getUserMedia, navigator, []);`,
	} {
		entries := hardAnalyze("http://app.example.test/x", body)
		if len(entries) != 1 || entries[0].Hits != 1 || !entries[0].Loud {
			t.Errorf("missed %q: %+v", body, entries)
		}
	}
}

// javascript: URLs and iframe srcdoc are executable
// surfaces; a sandboxed srcdoc without allow-scripts and
// a div href are not.
func TestWave44JavascriptURLAndSrcdoc(t *testing.T) {
	for _, body := range []string{
		`<a href="javascript:navigator.bluetooth.requestDevice()">x</a>`,
		`<a href="  JaVaScRiPt:navigator%2Eusb%2ErequestDevice()">x</a>`,
		"<form action=\"java\tscript:navigator.hid.requestDevice()\"></form>",
		`<button formaction="javascript:navigator.serial.requestPort()">x</button>`,
		`<iframe src="javascript:navigator.bluetooth.requestDevice()"></iframe>`,
		`<iframe srcdoc="<script>navigator.usb.requestDevice()</script>"></iframe>`,
		`<iframe sandbox="allow-scripts" srcdoc="<script>navigator.hid.requestDevice()</script>"></iframe>`,
		`<svg><animate onbegin="navigator.bluetooth.requestDevice()"></animate></svg>`,
		`<!--><script>navigator.bluetooth.requestDevice()</script>`,
		`<!---><script>navigator.usb.requestDevice()</script>`,
		`<!-- x --!><script>navigator.hid.requestDevice()</script>`,
	} {
		entries := hardAnalyze("http://app.example.test/x", body)
		if len(entries) != 1 || entries[0].Hits != 1 {
			t.Errorf("missed %q: %+v", body, entries)
		}
	}
	for _, body := range []string{
		`<div href="javascript:navigator.bluetooth.requestDevice()">x</div>`,
		`<iframe sandbox srcdoc="<script>navigator.usb.requestDevice()</script>"></iframe>`,
		`<iframe sandbox="allow-same-origin" srcdoc="<script>navigator.usb.requestDevice()</script>"></iframe>`,
		`<div ononline="navigator.bluetooth.requestDevice()">x</div>`,
	} {
		if entries := hardAnalyze("http://app.example.test/x", body); len(entries) != 0 {
			t.Errorf("inert %q counted: %+v", body, entries)
		}
	}
	if entries := hardAnalyze("http://app.example.test/x",
		`<body ononline="navigator.bluetooth.requestDevice()">x</body>`); len(entries) != 1 {
		t.Errorf("body ononline missed: %+v", entries)
	}
}

// Tracked aliases and destructured API objects count
// while they still hold the object; reassignment ends
// tracking, and a property of another object is not the
// alias.
func TestWave44AliasAndDestructure(t *testing.T) {
	for _, body := range []string{
		`const nav = navigator; nav.bluetooth.requestDevice();`,
		`const nav = window.navigator; const n2 = nav; n2.usb.requestDevice();`,
		`const bt = navigator.bluetooth; bt.requestDevice();`,
		`const bt = navigator.bluetooth; const b2 = bt; b2.requestDevice();`,
		`const {bluetooth} = navigator; bluetooth.requestDevice();`,
		`const {usb: u, geolocation: geo} = navigator; u.requestDevice(); geo.getCurrentPosition(f);`,
		`const nav = navigator; const {hid} = nav; hid.requestDevice();`,
		`const nav = navigator; const bt = nav.bluetooth; bt.requestDevice();`,
		`({serial: s} = navigator); s.requestPort();`,
		`const bt = navigator.bluetooth; Reflect.apply(bt.requestDevice, bt, []);`,
		`const nav = navigator; Reflect.apply(nav.hid.requestDevice, nav.hid, []);`,
		`let nav; nav = navigator; nav.mediaDevices.getUserMedia({});`,
		`const nav = navigator; nav.webkitGetUserMedia({}, ok, err);`,
	} {
		entries := hardAnalyze("https://app.example.test/x", body)
		if len(entries) != 1 || entries[0].Hits < 1 {
			t.Errorf("missed alias %q: %+v", body, entries)
		}
	}
	for _, body := range []string{
		`let bt = navigator.bluetooth; bt = fake; bt.requestDevice();`,
		`let nav = navigator; nav = {}; nav.bluetooth.requestDevice();`,
		`const bt = navigator.bluetooth; bt++; bt.requestDevice();`,
		`const bt = other.bluetooth; bt.requestDevice();`,
		`const {bluetooth: bt} = other; bt.requestDevice();`,
		`const bt = navigator.bluetooth; holder.bt.requestDevice();`,
		`bt.requestDevice(); const bt = navigator.bluetooth;`,
		`const nav = navigator || fallback; nav2.bluetooth.requestDevice();`,
	} {
		if entries := hardAnalyze("https://app.example.test/x", body); len(entries) != 0 {
			t.Errorf("stale/foreign alias %q counted: %+v", body, entries)
		}
	}
}

// A shadowed navigator/qualifier is a local binding, not
// the global; a navigator derived from the global and an
// IIFE window parameter stay live.
func TestWave44ShadowedGlobalsQuiet(t *testing.T) {
	for _, body := range []string{
		`function f(navigator) { navigator.bluetooth.requestDevice(); }`,
		`const navigator = fake; navigator.bluetooth.requestDevice();`,
		`const {navigator} = fake; navigator.usb.requestDevice();`,
		`let window = fake; window.navigator.bluetooth.requestDevice();`,
		`const Reflect = fake; Reflect.apply(navigator.bluetooth.requestDevice, null, []);`,
		`const nav = navigator; function g(navigator) { return 1; }`,
	} {
		entries := hardAnalyze("https://app.example.test/x", body)
		// The last body binds an alias but never calls.
		if len(entries) != 0 {
			t.Errorf("shadowed %q counted: %+v", body, entries)
		}
	}
	for _, body := range []string{
		`const navigator = window.navigator; navigator.bluetooth.requestDevice();`,
		`const {navigator} = window; navigator.usb.requestDevice();`,
		`(function(window) { window.navigator.hid.requestDevice(); })(window);`,
		`function f(navigator) { return 1; } window.navigator.bluetooth.requestDevice();`,
	} {
		entries := hardAnalyze("https://app.example.test/x", body)
		if len(entries) != 1 || entries[0].Hits != 1 {
			t.Errorf("live global %q missed: %+v", body, entries)
		}
	}
}

// Determinism and bounded work on alias-heavy input.
func TestWave44DeterminismHuge(t *testing.T) {
	body := strings.Repeat(
		`const nav = navigator; nav.bluetooth.requestDevice(); `, 2000)
	a := hardAnalyze("http://app.example.test/x", body)
	b := hardAnalyze("http://app.example.test/x", body)
	if len(a) != 1 || a[0].Hits != 2000 {
		t.Fatalf("huge alias body: %+v", a)
	}
	if len(b) != 1 || b[0].Hits != a[0].Hits ||
		strings.Join(b[0].Shapes, ",") != strings.Join(a[0].Shapes, ",") {
		t.Fatalf("non-deterministic: %+v vs %+v", a, b)
	}
}
