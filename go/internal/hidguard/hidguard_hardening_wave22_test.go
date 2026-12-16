package hidguard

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
		"<script>// navigator.hid.requestDevice({})\n</script>",
		`<script>/* navigator.hid.getDevices() */</script>`,
		`<script>const s = "navigator.hid.requestDevice()";</script>`,
		"<script>const s = `navigator.hid.getDevices()`;</script>",
		`<script>const r = /navigator\.hid\.requestDevice/;</script>`,
		`<p>navigator.hid.requestDevice()</p>`,
		`<script type="application/json">{"x":"navigator.hid.getDevices()"}</script>`,
		`<script src="x.js">navigator.hid.requestDevice()</script>`,
	}
	for _, body := range inert {
		if got := w22Verdicts(body, w22HTTPS); len(got) != 0 {
			t.Errorf("non-executable flagged %q: %v", body, got)
		}
	}
	if got := w22Verdicts("<script>const s = `${navigator.hid.getDevices()}`;</script>", w22HTTPS); got[VerdictGetDevices] != 1 {
		t.Errorf("template interpolation: %v", got)
	}
	if got := w22Verdicts(`<button onclick="navigator.hid.requestDevice({filters:[]})">x</button>`, w22HTTPS); got[VerdictRequestDevice] != 1 {
		t.Errorf("inline handler: %v", got)
	}
}

func TestWave22QualifiedAndMissingShapes(t *testing.T) {
	req := []string{
		`<script>window.navigator.hid.requestDevice({filters:[]})</script>`,
		`<script>globalThis.navigator['hid']['requestDevice']({filters:[]})</script>`,
		`<script>navigator?.hid?.requestDevice?.({filters:[]})</script>`,
		`<script>navigator /*c*/ . hid . requestDevice({filters:[]})</script>`,
		"<script>navigator\u00a0.\u00a0hid.requestDevice({filters:[]})</script>",
		`<script>navigator.hid.request\u0044evice({filters:[]})</script>`,
		`<script>const h = navigator.hid; h.requestDevice({filters:[]})</script>`,
		`<script>const {hid} = navigator; hid.requestDevice({filters:[]})</script>`,
		`<script>const {hid: h} = window.navigator; h.requestDevice({filters:[]})</script>`,
	}
	for _, body := range req {
		if got := w22Verdicts(body, w22HTTPS); got[VerdictRequestDevice] != 1 {
			t.Errorf("request shape %q: %v", body, got)
		}
	}
	if got := w22Verdicts(`<script>const h = navigator.hid; h.getDevices()</script>`, w22HTTPS); got[VerdictGetDevices] != 1 {
		t.Errorf("tracked getDevices: %v", got)
	}
	events := []string{
		`<script>navigator.hid.addEventListener('connect', f)</script>`,
		`<script>navigator.hid.addEventListener('dis' + 'connect', f)</script>`,
		`<script>const h = navigator.hid; h.addEventListener('connect', f)</script>`,
		`<script>navigator.hid.onconnect = f</script>`,
	}
	for _, body := range events {
		if got := w22Verdicts(body, w22HTTPS); got[VerdictDeviceEvent] != 1 {
			t.Errorf("device event shape %q: %v", body, got)
		}
	}
}

func TestWave22LookalikesInert(t *testing.T) {
	inert := []string{
		`<script>foo.navigator.hid.requestDevice()</script>`,
		`<script>mynavigator.hid.requestDevice()</script>`,
		`<script>navigator.hid2.requestDevice()</script>`,
		`<script>navigator.hid.requestDevice2()</script>`,
		`<script>navigator.hid.requestDevice</script>`,
		`<script>navigator.hid</script>`,
		`<script>const h = foo.hid; h.requestDevice()</script>`,
		`<script>hid.requestDevice()</script>`,
		`<script>navigator.hid.addEventListener('connect2', f)</script>`,
		`<script>el.addEventListener('connect', f)</script>`,
		"<script>navigator\uff0ehid.requestDevice()</script>",
	}
	for _, body := range inert {
		if got := w22Verdicts(body, w22HTTPS); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", body, got)
		}
	}
}

func TestWave22LoopbackAndInsecure(t *testing.T) {
	body := `<script>navigator.hid.getDevices()</script>`
	quiet := []string{
		"http://localhost./x", "http://app.localhost./x",
		"http://127.0.0.2/x", "http://127.1/x",
		"http://0x7f000001/x", "http://2130706433/x",
		"http://[0:0:0:0:0:0:0:1]/x", "http://%31%32%37.0.0.1/x",
	}
	for _, u := range quiet {
		got := w22Verdicts(body, u)
		if got[VerdictGetDevices] != 1 || got[VerdictInsecureContext] != 0 {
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
	huge := `<script>` + strings.Repeat("x();", 40000) + `navigator.hid.getDevices()</script>`
	if got := w22Verdicts(huge, w22HTTPS); got[VerdictGetDevices] != 1 {
		t.Errorf("huge body: %v", got)
	}
	beyond := `<script>` + strings.Repeat(" ", maxBodyScan) + `navigator.hid.getDevices()</script>`
	if got := w22Verdicts(beyond, w22HTTPS); len(got) != 0 {
		t.Errorf("beyond scan cap flagged: %v", got)
	}
	for _, status := range []int{199, 300} {
		got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: status, URL: w22HTTPS, ResponseBody: `<script>navigator.hid.getDevices()</script>`}})
		if len(got) != 0 {
			t.Errorf("status %d scanned", status)
		}
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " get ", Status: 200, URL: "https://app.example.test/a%01b", ResponseBody: `<script>navigator.hid.getDevices()</script>`},
		{IdentityLabel: "alice", Method: "GET", Status: 299, URL: "https://app.example.test/ab", ResponseBody: `<script>navigator.hid.getDevices()</script>`},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" || strings.Contains(got[0].Detail(), "\n") {
		t.Errorf("aggregation/normalisation: %+v", got)
	}
}
