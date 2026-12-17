package filepickerguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 30 FP-killer hardening: inert contexts, shadowed
// picker globals, picker aliases, optional-chain bracket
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
		`<textarea><script>showSaveFilePicker()</script></textarea>`,
		`<template><script>showSaveFilePicker()</script></template>`,
		`<noscript><script>showSaveFilePicker()</script></noscript>`,
		`<div once="showSaveFilePicker()"></div>`,
		"<script><!-- showSaveFilePicker()\n</script>",
		`<script>foo.showSaveFilePicker()</script>`,
		`<script>const x = showSaveFilePicker</script>`,
	}
	for _, body := range inert {
		if got := w30Verdicts(body, w30HTTPS); len(got) != 0 {
			t.Errorf("inert/lookalike flagged %q: %v", body, got)
		}
	}
	live := `<button onclick="showSaveFilePicker()">x</button>`
	if got := w30Verdicts(live, w30HTTPS); got[VerdictSavePicker] != 1 {
		t.Errorf("live handler: %v", got)
	}
}

func TestWave30QualifiedAndAliasSpellings(t *testing.T) {
	save := []string{
		`<script>window?.['showSaveFilePicker']?.()</script>`,
		`<script>window['showSave'+'FilePicker']()</script>`,
		`<script>const save = window.showSaveFilePicker; save()</script>`,
		`<script>const {showSaveFilePicker: save} = window; save()</script>`,
		`<script>handle?.createWritable?.()</script>`,
		`<script>item['getAsFileSystemHandle']()</script>`,
	}
	for _, body := range save {
		got := w30Verdicts(body, w30HTTPS)
		total := got[VerdictSavePicker] + got[VerdictCreateWritable] +
			got[VerdictFileSystemHandle]
		if total != 1 {
			t.Errorf("qualified/alias shape %q: %v", body, got)
		}
	}
	if got := w30Verdicts(`<script>'showSaveFilePicker' in window.foo</script>`, w30HTTPS); len(got) != 0 {
		t.Errorf("member feature test flagged: %v", got)
	}
	if got := w30Verdicts(`<script>'showSaveFilePicker' in (window)</script>`, w30HTTPS); got[VerdictSavePicker] != 1 {
		t.Errorf("parenthesised feature test: %v", got)
	}
}

func TestWave30ShadowedPicker(t *testing.T) {
	inert := []string{
		`<script>const showSaveFilePicker = fake; showSaveFilePicker()</script>`,
		`<script>function showSaveFilePicker(){} showSaveFilePicker()</script>`,
	}
	for _, body := range inert {
		if got := w30Verdicts(body, w30HTTPS); len(got) != 0 {
			t.Errorf("shadowed picker flagged %q: %v", body, got)
		}
	}
	// Shadowing one picker does not hide the others, and the
	// qualified global still counts.
	live := `<script>const showSaveFilePicker = fake; window.showSaveFilePicker(); showOpenFilePicker()</script>`
	got := w30Verdicts(live, w30HTTPS)
	if got[VerdictSavePicker] != 1 || got[VerdictOpenPicker] != 1 {
		t.Errorf("qualified/other picker past shadow: %v", got)
	}
}

func TestWave30AliasOrderAndReassignment(t *testing.T) {
	inert := []string{
		`<script>save(); const save = window.showSaveFilePicker</script>`,
		`<script>let save = window.showSaveFilePicker; save = fake; save()</script>`,
		`<script>foo.save = window.showSaveFilePicker; save()</script>`,
	}
	for _, body := range inert {
		if got := w30Verdicts(body, w30HTTPS); len(got) != 0 {
			t.Errorf("stale/foreign alias flagged %q: %v", body, got)
		}
	}
}

func TestWave30LoopbackSecretsDeterminism(t *testing.T) {
	body := `<script>showDirectoryPicker()</script>`
	for _, u := range []string{
		"http://127.0.0.1./x", "http://0177.1/x",
		"http://[::ffff:127.0.0.1]/x", "http://%6cocalhost/x",
	} {
		got := w30Verdicts(body, u)
		if got[VerdictDirectoryPicker] != 1 || got[VerdictInsecureContext] != 0 {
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
