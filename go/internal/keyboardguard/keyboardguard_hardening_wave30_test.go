package keyboardguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 30 FP-killer hardening: inert contexts, shadowed
// navigator, alias order/reassignment/foreign receivers,
// optional-chain bracket spellings, secret-free output.

func w30Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w30HTTPS = "https://app.example.test/x"

func TestWave30InertContexts(t *testing.T) {
	inert := []string{
		`<textarea><script>navigator.keyboard.lock()</script></textarea>`,
		`<template><script>navigator.keyboard.lock()</script></template>`,
		`<noscript><script>navigator.keyboard.lock()</script></noscript>`,
		`<style><script>navigator.keyboard.lock()</script></style>`,
		`<div once="navigator.keyboard.lock()"></div>`,
		"<script><!-- navigator.keyboard.lock()\n</script>",
		`<script>const s = "navigator.keyboard.lock()"</script>`,
		`<p>navigator.keyboard.lock()</p>`,
	}
	for _, body := range inert {
		if got := w30Verdicts(body, w30HTTPS); len(got) != 0 {
			t.Errorf("inert context flagged %q: %v", body, got)
		}
	}
	live := `<textarea>x</textarea><button onclick="navigator.keyboard.lock()">x</button>`
	if got := w30Verdicts(live, w30HTTPS); got[VerdictLock] != 1 {
		t.Errorf("live handler: %v", got)
	}
}

func TestWave30QualifiedSpellings(t *testing.T) {
	lock := []string{
		`<script>navigator?.['keyboard']?.['lock']?.()</script>`,
		`<script>window['navi'+'gator'].keyboard.lock()</script>`,
		`<script>navigator.keyboard['lo'+'ck']()</script>`,
		`<script>const {keyboard: kb} = window.navigator; kb.lock()</script>`,
		`<script>const kb = navigator.keyboard; kb['unlock']()</script>`,
	}
	for _, body := range lock {
		got := w30Verdicts(body, w30HTTPS)
		if got[VerdictLock]+got[VerdictUnlock] != 1 {
			t.Errorf("qualified shape %q: %v", body, got)
		}
	}
}

func TestWave30ShadowedNavigator(t *testing.T) {
	inert := []string{
		`<script>const navigator = fake; navigator.keyboard.lock()</script>`,
		`<script>function f(navigator){ navigator.keyboard.lock() }</script>`,
	}
	for _, body := range inert {
		if got := w30Verdicts(body, w30HTTPS); len(got) != 0 {
			t.Errorf("shadowed navigator flagged %q: %v", body, got)
		}
	}
	live := []string{
		`<script>const navigator = fake; window.navigator.keyboard.lock()</script>`,
		`<script>const navigator = window.navigator; navigator.keyboard.lock()</script>`,
	}
	for _, body := range live {
		if got := w30Verdicts(body, w30HTTPS); got[VerdictLock] != 1 {
			t.Errorf("qualified past shadow %q: %v", body, got)
		}
	}
}

func TestWave30AliasOrderAndForeign(t *testing.T) {
	inert := []string{
		`<script>kb.lock(); const kb = navigator.keyboard</script>`,
		`<script>let kb = navigator.keyboard; kb = fake; kb.lock()</script>`,
		`<script>foo.kb = navigator.keyboard; kb.lock()</script>`,
		`<script>const {keyboard: kb} = foo.navigator; kb.lock()</script>`,
		`<script>const kb = foo.navigator.keyboard; kb.lock()</script>`,
	}
	for _, body := range inert {
		if got := w30Verdicts(body, w30HTTPS); len(got) != 0 {
			t.Errorf("stale/foreign alias flagged %q: %v", body, got)
		}
	}
	live := `<script>const kb = navigator.keyboard; kb.lock(); kb.unlock()</script>`
	got := w30Verdicts(live, w30HTTPS)
	if got[VerdictLock] != 1 || got[VerdictUnlock] != 1 {
		t.Errorf("alias reuse: %v", got)
	}
}

func TestWave30LoopbackSecretsDeterminism(t *testing.T) {
	body := `<script>navigator.keyboard.lock()</script>`
	for _, u := range []string{
		"http://127.0.0.1./x", "http://0177.1/x",
		"http://[::ffff:127.0.0.1]/x", "http://%6cocalhost/x",
	} {
		got := w30Verdicts(body, u)
		if got[VerdictLock] != 1 || got[VerdictInsecureContext] != 0 {
			t.Errorf("loopback %s: %v", u, got)
		}
	}
	if got := w30Verdicts(body, "http://localhost.evil.example/x"); got[VerdictInsecureContext] != 1 {
		t.Errorf("localhost lookalike not loud: %v", got)
	}
	secret := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"
	exs := []models.Exchange{{
		IdentityLabel: " alice\n", Method: " get ", Status: 200,
		URL:          "https://user:" + secret + "@app.example.test/reset/" + secret + "?t=" + secret,
		ResponseBody: body,
	}}
	got := Analyze(exs)
	if len(got) != 1 || strings.Contains(got[0].Detail(), secret) ||
		strings.Contains(got[0].Template, secret) {
		t.Fatalf("secret leaked: %+v", got)
	}
	if again := Analyze(exs); !reflect.DeepEqual(got, again) {
		t.Fatalf("non-deterministic: %+v vs %+v", got, again)
	}
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil exchanges: %+v", got)
	}
}
