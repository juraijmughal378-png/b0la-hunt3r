package mediarecorderguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 30 FP-killer hardening: inert contexts, shadowed
// globals, alias order/reassignment, optional-chain bracket
// and bracket-concat spellings, secret-free output.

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
		`<textarea><script>new MediaRecorder(s)</script></textarea>`,
		`<title><script>new MediaRecorder(s)</script></title>`,
		`<style><script>new MediaRecorder(s)</script></style>`,
		`<template><script>new MediaRecorder(s)</script></template>`,
		`<template><template><script>new MediaRecorder(s)</script></template></template>`,
		`<noscript><script>new MediaRecorder(s)</script></noscript>`,
		`<xmp><script>new MediaRecorder(s)</script></xmp>`,
		`<plaintext><script>new MediaRecorder(s)</script>`,
		`<div once="new MediaRecorder(s)"></div>`,
		`<div only="new MediaRecorder(s)"></div>`,
		"<script><!-- new MediaRecorder(s)\n</script>",
		"<script>\n--> new MediaRecorder(s)\n</script>",
	}
	for _, body := range inert {
		if got := w30Verdicts(body, w30HTTPS); len(got) != 0 {
			t.Errorf("inert context flagged %q: %v", body, got)
		}
	}
	// Real shapes after inert contexts still count, and a
	// decrement-compare is not an HTML close comment.
	live := []string{
		`<textarea>x</textarea><script>new MediaRecorder(s)</script>`,
		`<template><p>x</p></template><script>new MediaRecorder(s)</script>`,
		`<button onclick="new MediaRecorder(s)">x</button>`,
		`<script>let a=2; while(a-->0){} new MediaRecorder(s)</script>`,
	}
	for _, body := range live {
		if got := w30Verdicts(body, w30HTTPS); got[VerdictRecorder] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
}

func TestWave30QualifiedSpellings(t *testing.T) {
	rec := []string{
		`<script>new window?.['MediaRecorder'](s)</script>`,
		`<script>new window['Media'+'Recorder'](s)</script>`,
		`<script>new window?.MediaRecorder(s)</script>`,
		`<script>const {MediaRecorder: MR} = window; new MR(s)</script>`,
		`<script>const MR = window.MediaRecorder; MR.isTypeSupported('audio/webm')</script>`,
		`<script>'MediaRecorder' in (window)</script>`,
	}
	for _, body := range rec {
		got := w30Verdicts(body, w30HTTPS)
		if got[VerdictRecorder]+got[VerdictIsTypeSupported] != 1 {
			t.Errorf("qualified shape %q: %v", body, got)
		}
	}
	// 'in' on a member object is not a global feature test.
	if got := w30Verdicts(`<script>'MediaRecorder' in window.foo</script>`, w30HTTPS); len(got) != 0 {
		t.Errorf("member feature test flagged: %v", got)
	}
}

func TestWave30ShadowedGlobal(t *testing.T) {
	inert := []string{
		`<script>class MediaRecorder {} new MediaRecorder(s)</script>`,
		`<script>const MediaRecorder = Fake; new MediaRecorder(s)</script>`,
		`<script>function f(MediaRecorder){ return new MediaRecorder(s) }</script>`,
		`<script>const MediaRecorder = Fake; typeof MediaRecorder</script>`,
	}
	for _, body := range inert {
		if got := w30Verdicts(body, w30HTTPS); len(got) != 0 {
			t.Errorf("shadowed global flagged %q: %v", body, got)
		}
	}
	live := []string{
		`<script>class MediaRecorder {} new window.MediaRecorder(s)</script>`,
		`<script>const MediaRecorder = window.MediaRecorder; new MediaRecorder(s)</script>`,
	}
	for _, body := range live {
		if got := w30Verdicts(body, w30HTTPS); got[VerdictRecorder] != 1 {
			t.Errorf("qualified past shadow %q: %v", body, got)
		}
	}
}

func TestWave30AliasOrderAndReassignment(t *testing.T) {
	inert := []string{
		`<script>new MR(s); const MR = window.MediaRecorder</script>`,
		`<script>let MR = window.MediaRecorder; MR = Fake; new MR(s)</script>`,
		`<script>foo.MR = window.MediaRecorder; new MR(s)</script>`,
	}
	for _, body := range inert {
		if got := w30Verdicts(body, w30HTTPS); len(got) != 0 {
			t.Errorf("stale/foreign alias flagged %q: %v", body, got)
		}
	}
	live := `<script>const MR = window.MediaRecorder; new MR(s); new MR(s)</script>`
	if got := w30Verdicts(live, w30HTTPS); got[VerdictRecorder] != 2 {
		t.Errorf("alias reuse: %v", got)
	}
}

func TestWave30LoopbackSecretsDeterminism(t *testing.T) {
	body := `<script>new MediaRecorder(s)</script>`
	for _, u := range []string{
		"http://127.0.0.1./x", "http://0177.0.0.1/x",
		"http://[::ffff:127.0.0.1]/x", "http://%6cocalhost/x",
	} {
		got := w30Verdicts(body, u)
		if got[VerdictRecorder] != 1 || got[VerdictInsecureContext] != 0 {
			t.Errorf("loopback %s: %v", u, got)
		}
	}
	secret := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"
	exs := []models.Exchange{{
		IdentityLabel: " alice\n", Method: " get ", Status: 200,
		URL:          "https://user:" + secret + "@app.example.test/reset/" + secret + "?t=" + secret + "#" + secret,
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
	if got := w30Verdicts("", w30HTTPS); len(got) != 0 {
		t.Fatalf("empty body: %v", got)
	}
}
