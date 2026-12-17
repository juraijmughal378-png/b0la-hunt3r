package geolocationguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 33 FP-killer hardening: inert containers and
// handler lookalikes, alias member/call binding, method
// feature tests and method aliases, bracket-concat /
// optional-bracket spellings, fullwidth loopback,
// aggregation and secret-free output.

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
		`<textarea><script>navigator.geolocation.getCurrentPosition(f)</script></textarea>`,
		`<template><script>navigator.geolocation.watchPosition(f)</script></template>`,
		`<noscript><script>navigator.geolocation.getCurrentPosition(f)</script></noscript>`,
		`<div once="navigator.geolocation.getCurrentPosition(f)"></div>`,
		`<div onbanana="navigator.geolocation.getCurrentPosition(f)"></div>`,
		"<script><!-- navigator.geolocation.getCurrentPosition(f)\n</script>",
		`<script>function f(){return /navigator.geolocation.getCurrentPosition(f)/.test(s)}</script>`,
		`<script>const g = navigator.geolocation(); g.getCurrentPosition(f)</script>`,
		`<script>const g = navigator.geolocation.foo; g.getCurrentPosition(f)</script>`,
		`<script>const g = navigator.geolocation[key]; g.getCurrentPosition(f)</script>`,
		`<script>'getCurrentPosition' in navigator.geolocation.foo</script>`,
		`<script>'getCurrentPosition' in foo.geolocation</script>`,
	}
	for _, body := range inert {
		if got := w33Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("inert/lookalike flagged %q: %v", body, got)
		}
	}
	if got := w33Verdicts(`<button onclick="navigator.geolocation.getCurrentPosition(f)">x</button>`, w33HTTPS); got[VerdictGetPosition] != 1 {
		t.Errorf("live handler: %v", got)
	}
}

func TestWave33QualifiedSpellings(t *testing.T) {
	for _, body := range []string{
		`<script>navigator?.['geolocation']?.['getCurrentPosition']?.(f)</script>`,
		`<script>navigator['geo'+'location']['getCurrent'+'Position'](f)</script>`,
		`<script>'getCurrentPosition' in navigator.geolocation</script>`,
		`<script>'getCurrent'+'Position' in (window.navigator.geolocation)</script>`,
		`<script>const gcp = navigator.geolocation.getCurrentPosition; gcp(f)</script>`,
		`<script>const {getCurrentPosition: gcp} = navigator.geolocation; gcp(f)</script>`,
		`<script>const {geolocation: geo = null} = navigator; geo.getCurrentPosition(f)</script>`,
	} {
		if got := w33Verdicts(body, w33HTTPS); got[VerdictGetPosition] != 1 {
			t.Errorf("getPosition shape %q: %v", body, got)
		}
	}
	if got := w33Verdicts(`<script>const {watchPosition} = navigator.geolocation; watchPosition(f)</script>`, w33HTTPS); got[VerdictWatchPosition] != 1 {
		t.Errorf("watch destructure: %v", got)
	}
	if got := w33Verdicts(`<script>const {getCurrentPosition: gcp} = foo.geolocation; gcp(f)</script>`, w33HTTPS); len(got) != 0 {
		t.Errorf("lookalike destructure flagged: %v", got)
	}
}

func TestWave33LoopbackSpellings(t *testing.T) {
	body := `<script>navigator.geolocation.watchPosition(f)</script>`
	for _, u := range []string{
		"http://ｌocalhost/x", "http://app。localhost/x",
		"http://[::ffff:127.0.0.1]/x", "http://0177.0.0.1/x",
	} {
		got := w33Verdicts(body, u)
		if got[VerdictWatchPosition] != 1 || got[VerdictInsecureContext] != 0 {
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
				ResponseBody: `<script>navigator.geolocation.getCurrentPosition(f, null, {k:'` + secret + `'})</script>`},
			{IdentityLabel: "alice", Method: "GET", Status: 201,
				URL:          "https://app.example.test/x",
				ResponseBody: `<script>navigator.geolocation.getCurrentPosition(f)</script>`},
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
	for _, body := range []string{"", "<script>", "<script>navigator.geolocation.", "\xff\xfe<script>"} {
		_ = w33Verdicts(body, w33HTTPS)
	}
	if got := w33Verdicts(`<script>navigator.geolocation.getCurrentPosition(f)</script>`, "://bad"); len(got) != 0 {
		t.Errorf("bad url flagged: %v", got)
	}
	if got := w33Verdicts("<script>navigator.geoloc\\u0061tion.getCurrentPosition(f)</script>", w33HTTPS); got[VerdictGetPosition] != 1 {
		t.Errorf("escape spelling hidden by prefilter: %v", got)
	}
}
