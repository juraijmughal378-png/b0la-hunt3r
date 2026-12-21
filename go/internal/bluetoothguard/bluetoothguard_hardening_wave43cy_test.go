package bluetoothguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 43 CY (2026-12-20), reviewer second pass:
// javascript: URLs and iframe srcdoc documents, missing
// handler attributes, .bind/Reflect.apply/prototype and
// parenthesised/frame receiver spellings, literal-only
// computed member names (paren, template interpolation,
// legacy octal escapes), and fullwidth/ideographic-dot
// loopback hosts. Only executable code may flag.

func wave43Verdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestWave43FalsePositives(t *testing.T) {
	bodies := []string{
		`<div href="javascript:navigator.bluetooth.requestDevice({})"></div>`,
		`<a href="https://example.test/?q=navigator.bluetooth.requestDevice({})">x</a>`,
		`<script src="javascript:navigator.bluetooth.requestDevice({})"></script>`,
		`<iframe sandbox srcdoc="<script>navigator.bluetooth.requestDevice({})</script>"></iframe>`,
		`<iframe sandbox="allow-same-origin" srcdoc="<script>navigator.bluetooth.requestDevice({})</script>"></iframe>`,
		`<textarea><iframe srcdoc="<script>navigator.bluetooth.requestDevice({})</script>"></iframe></textarea>`,
		`<div ononline="navigator.bluetooth.requestDevice({})"></div>`,
		`<script>const f=(navigator.bluetooth.requestDevice);</script>`,
		`<script>Reflect.apply(foo,navigator.bluetooth,[navigator.bluetooth.requestDevice])</script>`,
		`<script>foo.Bluetooth.prototype.requestDevice.call(x,{})</script>`,
		`<script>navigator['blue'+suffix].requestDevice({})</script>`,
		"<script>navigator[`blue${suffix}`].requestDevice({})</script>",
		`<script>myframes.navigator.bluetooth.requestDevice({})</script>`,
		`<script>foo.frames[0].navigator.bluetooth.requestDevice({})</script>`,
	}
	for _, body := range bodies {
		if got := wave43Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave43Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
}

func TestWave43TruePositives(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{`<script>navigator.bluetooth.requestDevice.bind(navigator.bluetooth)({})</script>`, VerdictRequestDevice},
		{`<script>navigator.bluetooth.requestLEScan.bind(navigator.bluetooth)({})</script>`, VerdictLeScan},
		{`<script>Reflect.apply(navigator.bluetooth.requestDevice,navigator.bluetooth,[{}])</script>`, VerdictRequestDevice},
		{`<script>window.Reflect.apply(window.navigator.bluetooth.requestLEScan,navigator.bluetooth,[{}])</script>`, VerdictLeScan},
		{`<script>Bluetooth.prototype.requestDevice.call(navigator.bluetooth,{})</script>`, VerdictRequestDevice},
		{`<script>(navigator.bluetooth.requestDevice)({})</script>`, VerdictRequestDevice},
		{`<script>foo((navigator.bluetooth.requestDevice)({}))</script>`, VerdictRequestDevice},
		{`<script>foo(navigator.bluetooth.requestDevice({}))</script>`, VerdictRequestDevice},
		{`<script>(navigator).bluetooth.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>(window.navigator).bluetooth.requestLEScan({})</script>`, VerdictLeScan},
		{`<script>frames.navigator.bluetooth.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>frames[0].navigator.bluetooth.requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>window.frames[1].navigator.bluetooth.requestLEScan({})</script>`, VerdictLeScan},
		{`<script>opener.navigator.bluetooth.requestDevice({})</script>`, VerdictRequestDevice},
		{"<script>navigator['blue\\164ooth'].requestDevice({})</script>", VerdictRequestDevice},
		{"<script>navigator['\\142luetooth']['request\\104evice']({})</script>", VerdictRequestDevice},
		{"<script>navigator[`blue${'tooth'}`].requestDevice({})</script>", VerdictRequestDevice},
		{"<script>navigator[`bluetooth`][`request${'Device'}`]({})</script>", VerdictRequestDevice},
		{`<script>navigator[('bluetooth')].requestDevice({})</script>`, VerdictRequestDevice},
		{`<script>navigator['blue'+('tooth')][('request'+'Device')]({})</script>`, VerdictRequestDevice},
		{`<a href="javascript:navigator.bluetooth.requestDevice({})">x</a>`, VerdictRequestDevice},
		{"<a href=\"  JaVaScRiPt:\tnavigator.bluetooth.requestLEScan({})\">x</a>", VerdictLeScan},
		{`<a href="javascript:navigator%2Ebluetooth%2ErequestDevice({})">x</a>`, VerdictRequestDevice},
		{`<form action="javascript:navigator.bluetooth.requestDevice({})"></form>`, VerdictRequestDevice},
		{`<button formaction="javascript:navigator.bluetooth.requestDevice({})">x</button>`, VerdictRequestDevice},
		{`<iframe src="javascript:navigator.bluetooth.requestDevice({})"></iframe>`, VerdictRequestDevice},
		{`<iframe srcdoc="<script>navigator.bluetooth.requestDevice({})</script>"></iframe>`, VerdictRequestDevice},
		{`<iframe sandbox="allow-scripts" srcdoc="<script>navigator.bluetooth.requestLEScan({})</script>"></iframe>`, VerdictLeScan},
		{`<iframe srcdoc="&lt;script&gt;navigator.bluetooth.requestDevice({})&lt;/script&gt;"></iframe>`, VerdictRequestDevice},
		{`<body ononline="navigator.bluetooth.requestDevice({})">`, VerdictRequestDevice},
		{`<body ongamepadconnected="navigator.bluetooth.requestDevice({})">`, VerdictRequestDevice},
		{`<div ondevicemotion="navigator.bluetooth.requestDevice({})"></div>`, VerdictRequestDevice},
		{`<div onvisibilitychange="navigator.bluetooth.requestLEScan({})"></div>`, VerdictLeScan},
	}
	for _, c := range cases {
		if got := wave43Verdicts(c.body, "https://app.example.test/x"); got[c.verdict] == 0 {
			t.Errorf("missed %q: want %s in %v", c.body, c.verdict, got)
		}
	}
}

func TestWave43LoopbackAndAggregation(t *testing.T) {
	body := "<script>navigator.bluetooth.requestDevice({})</script>"
	for _, u := range []string{
		"http://\uff4cocalhost/x",  // fullwidth l
		"http://localhost\u3002/x", // ideographic full stop
		"http://127\u30020\u30020\u30021/x",
		"http://127%EF%BD%A10%EF%BD%A10%EF%BD%A11/x", // percent-encoded halfwidth dot? see below
	} {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) == 0 {
			t.Errorf("want quiet entry for %q", u)
		}
		for _, e := range got {
			if e.Loud {
				t.Errorf("loopback marked loud for %q: %+v", u, e)
			}
		}
	}
	// Bidi-isolate padding must not split aggregation.
	got := Analyze([]models.Exchange{
		{IdentityLabel: "alice\u2066", Method: "G\u061cET", Status: 200, URL: "https://app.example.test/it\u200bems/123", ResponseBody: body},
		{IdentityLabel: "\u2069alice", Method: "get", Status: 201, URL: "https://app.example.test/items/456", ResponseBody: body},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 ||
		!strings.Contains(got[0].Template, "/items/") {
		t.Fatalf("format-rune padding split aggregation: %+v", got)
	}
}
