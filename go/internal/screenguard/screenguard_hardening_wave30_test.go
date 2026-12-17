package screenguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 30 FP-killer hardening: inert contexts, shadowed
// document, document aliases, optional-chain bracket
// spellings, secret-free output.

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
		`<textarea><script>el.requestFullscreen()</script></textarea>`,
		`<template><script>document.exitFullscreen()</script></template>`,
		`<noscript><script>el.requestFullscreen()</script></noscript>`,
		`<div once="el.requestFullscreen()"></div>`,
		"<script><!-- el.requestFullscreen()\n</script>",
		`<script>requestFullscreen()</script>`,
		`<script>el.exitFullscreen()</script>`,
		`<script>el.addEventListener('fullscreenchange', f)</script>`,
	}
	for _, body := range inert {
		if got := w30Verdicts(body, w30HTTPS); len(got) != 0 {
			t.Errorf("inert/lookalike flagged %q: %v", body, got)
		}
	}
	live := `<button onclick="document.documentElement.requestFullscreen()">x</button>`
	if got := w30Verdicts(live, w30HTTPS); got[VerdictRequest] != 1 {
		t.Errorf("live handler: %v", got)
	}
}

func TestWave30QualifiedAndAliasSpellings(t *testing.T) {
	cases := []struct {
		body, verdict string
	}{
		{`<script>el?.['requestFullscreen']?.()</script>`, VerdictRequest},
		{`<script>el['request'+'Fullscreen']()</script>`, VerdictRequest},
		{`<script>window?.['document']?.exitFullscreen?.()</script>`, VerdictExit},
		{`<script>const doc = document; doc.exitFullscreen()</script>`, VerdictExit},
		{`<script>const doc = window.document; doc.onfullscreenchange = f</script>`, VerdictChangeEvent},
		{`<script>window.addEventListener('fullscreen'+'change', f)</script>`, VerdictChangeEvent},
	}
	for _, c := range cases {
		if got := w30Verdicts(c.body, w30HTTPS); got[c.verdict] != 1 {
			t.Errorf("qualified/alias shape %q: %v", c.body, got)
		}
	}
}

func TestWave30ShadowedDocument(t *testing.T) {
	inert := []string{
		`<script>const document = fake; document.exitFullscreen()</script>`,
		`<script>const document = fake; document.onfullscreenchange = f</script>`,
		`<script>function f(document){ document.exitFullscreen() }</script>`,
	}
	for _, body := range inert {
		if got := w30Verdicts(body, w30HTTPS); len(got) != 0 {
			t.Errorf("shadowed document flagged %q: %v", body, got)
		}
	}
	live := []string{
		`<script>const document = fake; window.document.exitFullscreen()</script>`,
		`<script>const document = window.document; document.exitFullscreen()</script>`,
		`<script>const document = fake; addEventListener('fullscreenchange', f)</script>`,
	}
	for _, body := range live {
		got := w30Verdicts(body, w30HTTPS)
		if got[VerdictExit]+got[VerdictChangeEvent] != 1 {
			t.Errorf("qualified/bare past shadow %q: %v", body, got)
		}
	}
}

func TestWave30AliasOrderAndReassignment(t *testing.T) {
	inert := []string{
		`<script>doc.exitFullscreen(); const doc = document</script>`,
		`<script>let doc = document; doc = fake; doc.exitFullscreen()</script>`,
		`<script>foo.doc = document; doc.exitFullscreen()</script>`,
	}
	for _, body := range inert {
		if got := w30Verdicts(body, w30HTTPS); len(got) != 0 {
			t.Errorf("stale/foreign alias flagged %q: %v", body, got)
		}
	}
}

func TestWave30LoopbackSecretsDeterminism(t *testing.T) {
	body := `<script>el.requestFullscreen()</script>`
	for _, u := range []string{
		"http://127.0.0.1./x", "http://0177.1/x",
		"http://[::ffff:127.0.0.1]/x", "http://%6cocalhost/x",
	} {
		got := w30Verdicts(body, u)
		if got[VerdictRequest] != 1 || got[VerdictInsecureContext] != 0 {
			t.Errorf("loopback %s: %v", u, got)
		}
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
