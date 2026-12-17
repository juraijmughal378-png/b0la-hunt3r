package batteryguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 33 FP-killer hardening: inert containers and
// handler lookalikes, member feature receivers, shadowed
// BatteryManager, alias member binding, bracket-concat /
// optional-bracket / destructure spellings, fullwidth
// loopback, aggregation and secret-free output.

func w33Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w33HTTPS = "https://app.example.test/x"

func TestWave33InertContexts(t *testing.T) {
	inert := []string{
		`<textarea><script>navigator.getBattery()</script></textarea>`,
		`<title><script>navigator.getBattery()</script></title>`,
		`<template><script>navigator.getBattery()</script></template>`,
		`<template><template></template><script>navigator.getBattery()</script></template>`,
		`<noscript><script>navigator.getBattery()</script></noscript>`,
		`<style>/* <script>navigator.getBattery()</script> */</style>`,
		`<div once="navigator.getBattery()"></div>`,
		`<div onbanana="navigator.getBattery()"></div>`,
		`<div data-onclick="navigator.getBattery()"></div>`,
		`</div onclick="navigator.getBattery()">`,
		"<script><!-- navigator.getBattery()\n</script>",
		`<script>function f(){return /navigator.getBattery()/.test(s)}</script>`,
		`<script>'getBattery' in navigator.foo</script>`,
		`<script>'BatteryManager' in window.foo</script>`,
		`<script>class BatteryManager{}; typeof BatteryManager</script>`,
	}
	for _, body := range inert {
		if got := w33Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("inert/lookalike flagged %q: %v", body, got)
		}
	}
	// The call itself counts; only the member-bound alias
	// must not manufacture a change event.
	got := w33Verdicts(`<script>const b = await navigator.getBattery().foo; b.addEventListener('levelchange', f)</script>`, w33HTTPS)
	if got[VerdictGetBattery] != 1 || got[VerdictChangeEvent] != 0 {
		t.Errorf("member-bound alias: %v", got)
	}
	if got := w33Verdicts(`<button onclick="navigator.getBattery()">x</button>`, w33HTTPS); got[VerdictGetBattery] != 1 {
		t.Errorf("live handler: %v", got)
	}
	if got := w33Verdicts(`<script>class BatteryManager{}; typeof window.BatteryManager</script>`, w33HTTPS); got[VerdictManager] != 1 {
		t.Errorf("qualified manager under shadow: %v", got)
	}
}

func TestWave33QualifiedSpellings(t *testing.T) {
	for _, body := range []string{
		`<script>navigator?.['getBattery']?.()</script>`,
		`<script>navigator['get'+'Battery']()</script>`,
		`<script>window?.navigator?.['get'+'Battery']()</script>`,
		`<script>'getBattery' in (navigator)</script>`,
		`<script>const gb = navigator.getBattery; gb()</script>`,
		`<script>const {getBattery: gb} = navigator; gb()</script>`,
		`<script>const {getBattery} = window.navigator; getBattery()</script>`,
	} {
		if got := w33Verdicts(body, w33HTTPS); got[VerdictGetBattery] != 1 {
			t.Errorf("getBattery shape %q: %v", body, got)
		}
	}
	for _, body := range []string{
		`<script>navigator.getBattery().then(function(b){b.addEventListener('levelchange', f)})</script>`,
		`<script>navigator.getBattery().then(async b => b.onlevelchange = f)</script>`,
	} {
		if got := w33Verdicts(body, w33HTTPS); got[VerdictChangeEvent] != 1 {
			t.Errorf("change-event shape %q: %v", body, got)
		}
	}
	if got := w33Verdicts(`<script>const {getBattery: gb} = foo.navigator; gb()</script>`, w33HTTPS); len(got) != 0 {
		t.Errorf("lookalike destructure flagged: %v", got)
	}
}

func TestWave33LoopbackSpellings(t *testing.T) {
	body := `<script>navigator.getBattery()</script>`
	for _, u := range []string{
		"http://ｌocalhost/x", "http://app。localhost/x",
		"http://[::ffff:127.0.0.1]/x", "http://0177.0.0.1/x",
	} {
		got := w33Verdicts(body, u)
		if got[VerdictGetBattery] != 1 || got[VerdictInsecureContext] != 0 {
			t.Errorf("loopback %s: %v", u, got)
		}
	}
	if got := w33Verdicts(body, "http://ｌocalhost.evil.test/x"); got[VerdictInsecureContext] != 1 {
		t.Errorf("fullwidth lookalike not loud: %v", got)
	}
}

func TestWave33AggregationDeterminismSecrets(t *testing.T) {
	secret := "SECRETTOKEN1234567890"
	mk := func() []models.Exchange {
		return []models.Exchange{
			{IdentityLabel: " alice ", Method: " get ", Status: 200,
				URL:          "https://app.example.test/x?token=" + secret,
				ResponseBody: `<script>navigator.getBattery('` + secret + `')</script>`},
			{IdentityLabel: "alice", Method: "GET", Status: 201,
				URL:          "https://app.example.test/x",
				ResponseBody: `<script>navigator.getBattery()</script>`},
		}
	}
	got := Analyze(mk())
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 ||
		got[0].Identities[0] != "alice" || got[0].Method != "GET" {
		t.Fatalf("aggregation: %+v", got)
	}
	if strings.Contains(got[0].Detail(), secret) || strings.Contains(got[0].Detail(), "\n") {
		t.Fatalf("detail leaks/injects: %s", got[0].Detail())
	}
	if again := Analyze(mk()); !reflect.DeepEqual(got, again) {
		t.Fatalf("non-deterministic: %+v vs %+v", got, again)
	}
}

func TestWave33EmptyAndMalformed(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Errorf("nil: %+v", got)
	}
	for _, body := range []string{"", "<script>", "<script>navigator.getBattery(", "\xff\xfe<script>"} {
		_ = w33Verdicts(body, w33HTTPS)
	}
	if got := w33Verdicts(`<script>navigator.getBattery()</script>`, "://bad"); len(got) != 0 {
		t.Errorf("bad url flagged: %v", got)
	}
	if got := w33Verdicts("<script>navigator.getB\\u0061ttery()</script>", w33HTTPS); got[VerdictGetBattery] != 1 {
		t.Errorf("escape spelling hidden by prefilter: %v", got)
	}
}
