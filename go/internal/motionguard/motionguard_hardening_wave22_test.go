package motionguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func w22Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w22HTTPS = "https://app.example.test/x"

func TestWave22NonExecutableInert(t *testing.T) {
	inert := []string{
		"<script>// DeviceMotionEvent.requestPermission()\n</script>",
		`<script>/* addEventListener('devicemotion', f) */</script>`,
		`<script>const s = "DeviceOrientationEvent";</script>`,
		"<script>const s = `devicemotion`;</script>",
		`<script>const r = /DeviceMotionEvent/;</script>`,
		`<p>DeviceMotionEvent</p>`,
		`<script type="application/json">{"x":"DeviceMotionEvent"}</script>`,
		`<script src="x.js">DeviceMotionEvent.requestPermission()</script>`,
		`<script>addEventListener('devicemotion2', f)</script>`,
	}
	for _, body := range inert {
		if got := w22Verdicts(body, w22HTTPS); len(got) != 0 {
			t.Errorf("non-executable flagged %q: %v", body, got)
		}
	}
	if got := w22Verdicts("<script>const s = `${DeviceMotionEvent}`;</script>", w22HTTPS); got[VerdictMotionEvent] != 1 {
		t.Errorf("template interpolation: %v", got)
	}
	if got := w22Verdicts(`<button onclick="DeviceMotionEvent.requestPermission()">x</button>`, w22HTTPS); got[VerdictPermission] != 1 {
		t.Errorf("inline handler: %v", got)
	}
}

func TestWave22QualifiedAndMissingShapes(t *testing.T) {
	motion := []string{
		`<script>addEventListener('devicemotion', f)</script>`,
		`<script>window.addEventListener('device' + 'motion', f)</script>`,
		`<script>window.ondevicemotion = f</script>`,
		`<script>ondevicemotion = f</script>`,
		`<script>if ('DeviceMotionEvent' in window) {}</script>`,
		`<script>if (typeof DeviceMotionEvent !== 'undefined') {}</script>`,
		`<script>new DeviceMotionEvent('devicemotion')</script>`,
		`<script>window.DeviceMotionEvent</script>`,
		`<script>const E = Device\u004dotionEvent;</script>`,
	}
	for _, body := range motion {
		if got := w22Verdicts(body, w22HTTPS); got[VerdictMotionEvent] != 1 {
			t.Errorf("motion shape %q: %v", body, got)
		}
	}
	orientation := []string{
		`<script>addEventListener('deviceorientation', f)</script>`,
		`<script>addEventListener('deviceorientationabsolute', f)</script>`,
		`<script>window.ondeviceorientationabsolute = f</script>`,
		`<script>globalThis.DeviceOrientationEvent</script>`,
	}
	for _, body := range orientation {
		if got := w22Verdicts(body, w22HTTPS); got[VerdictOrientationEvent] != 1 {
			t.Errorf("orientation shape %q: %v", body, got)
		}
	}
	perm := []string{
		`<script>DeviceMotionEvent.requestPermission()</script>`,
		`<script>window.DeviceOrientationEvent?.requestPermission?.()</script>`,
		`<script>window['DeviceMotionEvent']['requestPermission']()</script>`,
	}
	for _, body := range perm {
		got := w22Verdicts(body, w22HTTPS)
		if got[VerdictPermission] != 1 || got[VerdictMotionEvent]+got[VerdictOrientationEvent] != 0 {
			t.Errorf("permission shape %q: %v", body, got)
		}
	}
}

func TestWave22LookalikesInert(t *testing.T) {
	inert := []string{
		`<script>Notification.requestPermission()</script>`,
		`<script>foo.requestPermission()</script>`,
		`<script>foo.DeviceMotionEvent</script>`,
		`<script>myDeviceMotionEvent</script>`,
		`<script>DeviceMotionEvent2</script>`,
		`<script>class DeviceMotionEvent {}</script>`,
		`<script>const o = {DeviceMotionEvent: 1};</script>`,
		`<script>el.addEventListener('devicemotion', f)</script>`,
		`<script>document.addEventListener('devicemotion', f)</script>`,
		`<script>addEventListener('devicemotion' + suffix, f)</script>`,
		`<script>addEventListener(name, f)</script>`,
		`<script>window.ondevicemotion == f</script>`,
		`<script>foo.ondevicemotion = f</script>`,
	}
	for _, body := range inert {
		if got := w22Verdicts(body, w22HTTPS); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", body, got)
		}
	}
}

func TestWave22LoopbackAndInsecure(t *testing.T) {
	body := `<script>addEventListener('devicemotion', f)</script>`
	quiet := []string{
		"http://localhost./x", "http://app.localhost./x",
		"http://127.0.0.2/x", "http://127.1/x",
		"http://0x7f000001/x", "http://2130706433/x",
		"http://[0:0:0:0:0:0:0:1]/x", "http://%31%32%37.0.0.1/x",
	}
	for _, u := range quiet {
		got := w22Verdicts(body, u)
		if got[VerdictMotionEvent] != 1 || got[VerdictInsecureContext] != 0 {
			t.Errorf("loopback %s: %v", u, got)
		}
	}
	for _, u := range []string{"http://app.example.test/x", "http://127.1.2.999/x"} {
		if got := w22Verdicts(body, u); got[VerdictInsecureContext] != 1 {
			t.Errorf("insecure %s: %v", u, got)
		}
	}
}

func TestWave22HugeBoundaryAggregation(t *testing.T) {
	huge := `<script>` + strings.Repeat("x();", 40000) + `addEventListener('devicemotion', f)</script>`
	if got := w22Verdicts(huge, w22HTTPS); got[VerdictMotionEvent] != 1 {
		t.Errorf("huge body: %v", got)
	}
	beyond := `<script>` + strings.Repeat(" ", maxBodyScan) + `DeviceMotionEvent</script>`
	if got := w22Verdicts(beyond, w22HTTPS); len(got) != 0 {
		t.Errorf("beyond scan cap flagged: %v", got)
	}
	for _, status := range []int{199, 300} {
		got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: status, URL: w22HTTPS, ResponseBody: `<script>DeviceMotionEvent</script>`}})
		if len(got) != 0 {
			t.Errorf("status %d scanned", status)
		}
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " get ", Status: 200, URL: "https://app.example.test/a%01b", ResponseBody: `<script>DeviceMotionEvent</script>`},
		{IdentityLabel: "alice", Method: "GET", Status: 299, URL: "https://app.example.test/ab", ResponseBody: `<script>DeviceMotionEvent</script>`},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" || strings.Contains(got[0].Detail(), "\n") {
		t.Errorf("aggregation/normalisation: %+v", got)
	}
}
