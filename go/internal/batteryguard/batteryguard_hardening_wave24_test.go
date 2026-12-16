package batteryguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func w24Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w24HTTPS = "https://app.example.test/x"

func TestWave24NonExecutableInert(t *testing.T) {
	inert := []string{
		"<script>// navigator.getBattery()\n</script>",
		"<script>/* navigator.getBattery() */</script>",
		"<script>const s = \"navigator.getBattery()\";</script>",
		"<script>const s = `navigator.getBattery()`;</script>",
		"<p>navigator.getBattery()</p>",
		"<script type=\"application/json\">{\"x\":\"navigator.getBattery()\"}</script>",
		"<script src=\"x.js\">navigator.getBattery()</script>",
	}
	for _, body := range inert {
		if got := w24Verdicts(body, w24HTTPS); len(got) != 0 {
			t.Errorf("non-executable flagged %q: %v", body, got)
		}
	}
	if got := w24Verdicts("<script>const s = `${navigator.getBattery()}`;</script>", w24HTTPS); got[VerdictGetBattery] != 1 {
		t.Errorf("template interpolation: %v", got)
	}
	if got := w24Verdicts("<button onclick=\"navigator.getBattery()\">x</button>", w24HTTPS); got[VerdictGetBattery] != 1 {
		t.Errorf("inline handler: %v", got)
	}
}

func TestWave24QualifiedAndMissingShapes(t *testing.T) {
	for _, body := range []string{
		"<script>window.navigator.getBattery()</script>",
		"<script>globalThis.navigator['getBattery']()</script>",
		"<script>navigator?.getBattery?.()</script>",
		"<script>navigator /*c*/ . getBattery()</script>",
		"<script>navigator\u00a0.\u00a0getBattery()</script>",
		"<script>navigator.getB\\u0061ttery()</script>",
		"<script>'getBattery' in navigator</script>",
		"<script>'get'+'Battery' in window.navigator</script>",
	} {
		if got := w24Verdicts(body, w24HTTPS); got[VerdictGetBattery] != 1 {
			t.Errorf("VerdictGetBattery shape %q: %v", body, got)
		}
	}
	for _, body := range []string{
		"<script>'BatteryManager' in window</script>",
		"<script>typeof BatteryManager</script>",
		"<script>window.BatteryManager</script>",
		"<script>x instanceof BatteryManager</script>",
		"<script>typeof window['BatteryManager']</script>",
	} {
		if got := w24Verdicts(body, w24HTTPS); got[VerdictManager] != 1 {
			t.Errorf("VerdictManager shape %q: %v", body, got)
		}
	}
	for _, body := range []string{
		"<script>const b = await navigator.getBattery(); b.addEventListener('levelchange', f)</script>",
		"<script>const b = await navigator.getBattery(); b.onchargingchange = f</script>",
		"<script>(await navigator.getBattery()).addEventListener('charging'+'change', f)</script>",
		"<script>const bat = await window.navigator.getBattery(); bat.addEventListener('dischargingtimechange', f)</script>",
		"<script>navigator.getBattery().then(b => b.addEventListener('levelchange', f))</script>",
	} {
		if got := w24Verdicts(body, w24HTTPS); got[VerdictChangeEvent] != 1 {
			t.Errorf("VerdictChangeEvent shape %q: %v", body, got)
		}
	}
}

func TestWave24LookalikesInert(t *testing.T) {
	inert := []string{
		"<script>foo.navigator.getBattery()</script>",
		"<script>mynavigator.getBattery()</script>",
		"<script>navigator.getBattery2()</script>",
		"<script>navigator.getBattery</script>",
		"<script>getBattery()</script>",
		"<script>class BatteryManager {}</script>",
		"<script>const o = {BatteryManager: 1}</script>",
		"<script>BatteryManager</script>",
		"<script>foo.BatteryManager</script>",
		"<script>b.addEventListener('levelchange', f)</script>",
		"<script>const b = await foo.getBattery(); b.addEventListener('levelchange', f)</script>",
		"<script>navigator\uff0egetBattery()</script>",
		"<script>navigator.getBattery\u200d()</script>",
		"<script>'getBattery' in foo</script>",
		"<script>'BatteryManager' in foo</script>",
	}
	for _, body := range inert {
		if got := w24Verdicts(body, w24HTTPS); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", body, got)
		}
	}
	if got := w24Verdicts(`<script>const b = await navigator.getBattery(); b.addEventListener('level'+x, f)</script>`, w24HTTPS); got[VerdictChangeEvent] != 0 {
		t.Errorf("dynamic event name flagged: %v", got)
	}
	if got := w24Verdicts(`<script>const b = await navigator.getBattery(); b.onlevelchange == f</script>`, w24HTTPS); got[VerdictChangeEvent] != 0 {
		t.Errorf("handler comparison flagged: %v", got)
	}
}

func TestWave24LoopbackAndInsecure(t *testing.T) {
	body := "<script>navigator.getBattery()</script>"
	quiet := []string{
		"http://localhost./x", "http://app.localhost./x",
		"http://127.0.0.2/x", "http://127.1/x",
		"http://0x7f000001/x", "http://2130706433/x",
		"http://[0:0:0:0:0:0:0:1]/x", "http://%31%32%37.0.0.1/x",
	}
	for _, u := range quiet {
		got := w24Verdicts(body, u)
		if got[VerdictGetBattery] != 1 || got[VerdictInsecureContext] != 0 {
			t.Errorf("loopback %s: %v", u, got)
		}
	}
	for _, u := range []string{"http://app.example.test/x", "http://127.1.2.999/x"} {
		if got := w24Verdicts(body, u); got[VerdictInsecureContext] != 1 {
			t.Errorf("insecure %s: %v", u, got)
		}
	}
}

func TestWave24HugeBoundaryAggregation(t *testing.T) {
	huge := `<script>` + strings.Repeat("x();", 40000) + "navigator.getBattery()</script>"
	if got := w24Verdicts(huge, w24HTTPS); got[VerdictGetBattery] != 1 {
		t.Errorf("huge body: %v", got)
	}
	beyond := `<script>` + strings.Repeat(" ", maxBodyScan) + "navigator.getBattery()</script>"
	if got := w24Verdicts(beyond, w24HTTPS); len(got) != 0 {
		t.Errorf("beyond scan cap flagged: %v", got)
	}
	for _, status := range []int{199, 300} {
		got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: status, URL: w24HTTPS, ResponseBody: "<script>navigator.getBattery()</script>"}})
		if len(got) != 0 {
			t.Errorf("status %d scanned", status)
		}
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " get ", Status: 200, URL: "https://app.example.test/a%01b", ResponseBody: "<script>navigator.getBattery()</script>"},
		{IdentityLabel: "alice", Method: "GET", Status: 299, URL: "https://app.example.test/ab", ResponseBody: "<script>navigator.getBattery()</script>"},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" || strings.Contains(got[0].Detail(), "\n") {
		t.Errorf("aggregation/normalisation: %+v", got)
	}
}
