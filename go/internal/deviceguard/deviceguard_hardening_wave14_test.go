package deviceguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 14 (extra): invocation spellings that evaded every
// apiPattern — .call/.apply/.bind, a parenthesised callee,
// qualifier chains through top/parent/repeated globals, a
// parenthesised qualifier or navigator, and the legacy
// vendor-prefixed getUserMedia — must inventory exactly
// like the direct call, loud on http and quiet on https.
func TestWave14InvocationSpellingsCounted(t *testing.T) {
	cases := []struct {
		body  string
		shape string
	}{
		{`navigator.bluetooth.requestDevice.call(navigator.bluetooth,{});`, "bluetooth:requestDevice"},
		{`navigator.geolocation.getCurrentPosition.apply(navigator.geolocation,[ok]);`, "geolocation:getCurrentPosition"},
		{`navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices)({video:true});`, "mediaDevices:getUserMedia"},
		{`navigator.serial.requestPort.call(navigator.serial);`, "serial:requestPort"},
		{`(navigator.usb.requestDevice)({filters:[]});`, "usb:requestDevice"},
		{`(navigator.hid.requestDevice).call(navigator.hid,{});`, "hid:requestDevice"},
		{`globalThis.window.navigator.serial.requestPort();`, "serial:requestPort"},
		{`window.top.navigator.bluetooth.requestDevice({});`, "bluetooth:requestDevice"},
		{`window.window.navigator.usb.requestDevice({});`, "usb:requestDevice"},
		{`parent.navigator.geolocation.watchPosition(ok);`, "geolocation:watchPosition"},
		{`top.navigator.mediaDevices.getUserMedia({audio:true});`, "mediaDevices:getUserMedia"},
		{`(window).navigator.usb.requestDevice({});`, "usb:requestDevice"},
		{`(navigator).bluetooth.requestDevice({});`, "bluetooth:requestDevice"},
		{`navigator.webkitGetUserMedia({video:true},ok,err);`, "mediaDevices:getUserMedia"},
		{`navigator.mozGetUserMedia({video:true},ok,err);`, "mediaDevices:getUserMedia"},
		{`navigator.msGetUserMedia({video:true},ok,err);`, "mediaDevices:getUserMedia"},
	}
	for _, tc := range cases {
		for _, tcURL := range []struct {
			url     string
			verdict string
			loud    bool
		}{
			{"https://app.example.test/x", VerdictPowerfulAPI, false},
			{"http://app.example.test/x", VerdictInsecureContextAPI, true},
		} {
			entries := Analyze([]models.Exchange{page(tcURL.url, tc.body)})
			if len(entries) != 1 || entries[0].Hits != 1 ||
				entries[0].Verdict != tcURL.verdict ||
				entries[0].Loud != tcURL.loud ||
				len(entries[0].Shapes) != 1 ||
				entries[0].Shapes[0] != tc.shape {
				t.Errorf("%s %q: entries = %+v, want one %s hit shape %s",
					tcURL.url, tc.body, entries, tcURL.verdict, tc.shape)
			}
		}
	}
	// A direct call and its .call spelling in one body are
	// two hits of one aggregated entry, not one or three.
	entries := Analyze([]models.Exchange{page("https://app.example.test/x",
		`navigator.bluetooth.requestDevice({});`+
			`navigator.bluetooth.requestDevice.call(navigator.bluetooth,{});`)})
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Fatalf("direct+call entries = %+v, want one entry, 2 hits", entries)
	}
}

// The widened prefix/suffix must not invent calls: a
// qualifier that is really a property of something else, a
// lookalike identifier, a bare method reference and a
// .call/.bind reference without invocation stay inert.
func TestWave14LookalikesStayInert(t *testing.T) {
	for _, body := range []string{
		`foo.window.navigator.bluetooth.requestDevice({});`,
		`x.top.navigator.bluetooth.requestDevice({});`,
		`x.parent.navigator.geolocation.getCurrentPosition(ok);`,
		`mynavigator.bluetooth.requestDevice({});`,
		`navigator2.bluetooth.requestDevice({});`,
		`window2.navigator.bluetooth.requestDevice({});`,
		`topical.navigator.bluetooth.requestDevice({});`,
		`parental.navigator.bluetooth.requestDevice({});`,
		`navigator.bluetooth.requestDevice;`,
		`navigator.bluetooth.requestDevice.call;`,
		`navigator.bluetooth.requestDevice.bind;`,
		`navigator.bluetooth.requestDevice.callx(navigator.bluetooth,{});`,
		`navigator.bluetooth.requestDevice2({});`,
		`navigator.webkitGetUserMedia2({video:true},ok,err);`,
		`const s = "navigator.bluetooth.requestDevice.call(x,{})";`,
		`// navigator.bluetooth.requestDevice.call(x,{})`,
	} {
		if entries := Analyze([]models.Exchange{
			page("http://app.example.test/x", body),
		}); len(entries) != 0 {
			t.Errorf("%q: entries = %+v, want none", body, entries)
		}
	}
	// Detail for a wave-14 spelling carries the shape and
	// no part of the call arguments.
	entries := Analyze([]models.Exchange{page("http://app.example.test/x",
		`navigator.webkitGetUserMedia({video:true},ok,err);`)})
	if len(entries) != 1 ||
		!strings.Contains(entries[0].Detail(), "mediaDevices:getUserMedia") {
		t.Fatalf("entries = %+v", entries)
	}
}
