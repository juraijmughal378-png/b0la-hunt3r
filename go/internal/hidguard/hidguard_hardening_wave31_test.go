package hidguard

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 31 FP-killer hardening: inert contexts, shadowed
// navigator, alias order/reassignment/chains,
// destructure spellings, stress bounds, secrets.

func w31Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w31HTTPS = "https://app.example.test/x"

func TestWave31InertContexts(t *testing.T) {
	inert := []string{
		`<textarea><script>navigator.hid.requestDevice({})</script></textarea>`,
		`<template><script>navigator.hid.getDevices()</script></template>`,
		`<noscript><script>navigator.hid.getDevices()</script></noscript>`,
		`<div once="navigator.hid.getDevices()"></div>`,
		`<div only="navigator.hid.requestDevice({})"></div>`,
		"<script><!-- navigator.hid.getDevices()\n</script>",
		`<script>const navigator = fake; navigator.hid.requestDevice({})</script>`,
		`<script>function f(navigator){ navigator.hid.getDevices() }</script>`,
		`<script>const h = navigator.hid; function f(){return /h.requestDevice()/.test(s)}</script>`,
	}
	for _, body := range inert {
		if got := w31Verdicts(body, w31HTTPS); len(got) != 0 {
			t.Errorf("inert context flagged %q: %v", body, got)
		}
	}
	live := []string{
		`<script>const navigator = fake; window.navigator.hid.getDevices()</script>`,
		`<script>x-- / 2; navigator.hid.getDevices(); y = a / b;</script>`,
	}
	for _, body := range live {
		if got := w31Verdicts(body, w31HTTPS); got[VerdictGetDevices] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
}

func TestWave31AliasShapes(t *testing.T) {
	req := []string{
		`<script>const {hid, gpu} = navigator; hid.requestDevice({})</script>`,
		`<script>const {gpu, hid} = navigator; hid.requestDevice({})</script>`,
		`<script>const {hid: h, gpu} = navigator; h.requestDevice({})</script>`,
		`<script>const {hid: h = fallback} = navigator; h.requestDevice({})</script>`,
		`<script>const h = navigator.hid; const h2 = h; h2.requestDevice({})</script>`,
		`<script>navigator.hid.requestDevice.call(navigator.hid, {})</script>`,
		`<script>navigator['hi'+'d'].requestDevice({})</script>`,
		`<script>const h2 = h = navigator.hid; h2.requestDevice({}); h.requestDevice({})</script>`,
	}
	for _, body := range req {
		want := 1
		if strings.Contains(body, "h2.requestDevice") && strings.Contains(body, "h.requestDevice") {
			want = 2
		}
		if got := w31Verdicts(body, w31HTTPS); got[VerdictRequestDevice] != want {
			t.Errorf("request shape %q: %v want %d", body, got, want)
		}
	}
	events := []string{
		`<script>const {gpu, hid: h} = navigator; h.addEventListener('connect', f)</script>`,
		`<script>const h = navigator.hid; const h2 = h; h2.onconnect = f</script>`,
	}
	for _, body := range events {
		if got := w31Verdicts(body, w31HTTPS); got[VerdictDeviceEvent] != 1 {
			t.Errorf("event shape %q: %v", body, got)
		}
	}
}

func TestWave31AliasOrderAndReassignment(t *testing.T) {
	inert := []string{
		`<script>h.requestDevice({}); const h = navigator.hid</script>`,
		`<script>let h = navigator.hid; h = foo; h.requestDevice({})</script>`,
		`<script>let h = navigator.hid; h += 1; h.requestDevice({})</script>`,
		`<script>foo.h = navigator.hid; h.requestDevice({})</script>`,
		`<script>let h = navigator.hid; h = foo; h.addEventListener('connect', f)</script>`,
	}
	for _, body := range inert {
		if got := w31Verdicts(body, w31HTTPS); len(got) != 0 {
			t.Errorf("stale alias flagged %q: %v", body, got)
		}
	}
	live := `<script>const h = navigator.hid; h.requestDevice({}); h.requestDevice({})</script>`
	if got := w31Verdicts(live, w31HTTPS); got[VerdictRequestDevice] != 2 {
		t.Errorf("alias reuse: %v", got)
	}
	rebound := `<script>let h = navigator.hid; h = foo; h = navigator.hid; h.getDevices()</script>`
	if got := w31Verdicts(rebound, w31HTTPS); got[VerdictGetDevices] != 1 {
		t.Errorf("rebound alias: %v", got)
	}
}

func TestWave31StressBounds(t *testing.T) {
	nested := "<script>const s=" + strings.Repeat("`${", 2000) + "1" +
		strings.Repeat("}`", 2000) + ";navigator.hid.getDevices()</script>"
	if got := w31Verdicts(nested, w31HTTPS); got[VerdictGetDevices] != 1 {
		t.Errorf("nested templates: %v", got)
	}
	var b strings.Builder
	b.WriteString("<script>")
	for i := 0; i < 4000; i++ {
		fmt.Fprintf(&b, "const h%d=navigator.hid;", i)
	}
	b.WriteString("h3999.getDevices()</script>")
	if got := w31Verdicts(b.String(), w31HTTPS); got[VerdictGetDevices] != 1 {
		t.Errorf("alias stress: %v", got)
	}
	benign := "<script>" + strings.Repeat("render(item);", 16000) + "</script>"
	if got := w31Verdicts(benign, w31HTTPS); len(got) != 0 {
		t.Errorf("benign huge body flagged: %v", got)
	}
}

func TestWave31LoopbackSecretsDeterminism(t *testing.T) {
	body := `<script>navigator.hid.getDevices()</script>`
	for _, u := range []string{
		"http://127.0.0.1./x", "http://0177.0.0.1/x",
		"http://[::ffff:127.0.0.1]/x", "http://%6cocalhost/x",
	} {
		got := w31Verdicts(body, u)
		if got[VerdictGetDevices] != 1 || got[VerdictInsecureContext] != 0 {
			t.Errorf("loopback %s: %v", u, got)
		}
	}
	for _, u := range []string{`http:\\app.example.test\x`, "ht\ttp://app.example.test/x"} {
		if got := w31Verdicts(body, u); got[VerdictInsecureContext] != 1 {
			t.Errorf("browser-normalised http %q: %v", u, got)
		}
	}
	secret := strings.Repeat("ab12", 8)
	exs := []models.Exchange{
		{IdentityLabel: "alice\u2028", Method: "G\u00a0ET", Status: 200,
			URL:          "https://user:" + secret + "@app.example.test/reset/" + secret + "?t=" + secret,
			ResponseBody: body},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/reset/" + secret, ResponseBody: body},
	}
	got := Analyze(exs)
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 ||
		strings.Contains(got[0].Detail(), secret) ||
		strings.Contains(got[0].Detail(), "\u2028") ||
		strings.Contains(got[0].Template, secret) {
		t.Fatalf("secret/padding: %+v", got)
	}
	if again := Analyze(exs); !reflect.DeepEqual(got, again) {
		t.Fatalf("non-deterministic: %+v vs %+v", got, again)
	}
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil exchanges: %+v", got)
	}
	if got := w31Verdicts("", w31HTTPS); len(got) != 0 {
		t.Fatalf("empty body: %v", got)
	}
}
