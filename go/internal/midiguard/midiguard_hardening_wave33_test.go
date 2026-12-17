package midiguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 33 FP-killer hardening: sysex only as a direct
// options-object key (last duplicate wins, spread after
// it unproves it), inert containers, member feature
// receivers, instance member binding and dedupe,
// bracket-concat / destructure spellings, fullwidth
// loopback, aggregation and secret-free output.

func w33Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w33HTTPS = "https://app.example.test/x"

func TestWave33SysexDirectObjectOnly(t *testing.T) {
	quiet := []string{
		`<script>navigator.requestMIDIAccess(foo({sysex:true}))</script>`,
		`<script>navigator.requestMIDIAccess([{sysex:true}])</script>`,
		`<script>navigator.requestMIDIAccess({nested:{sysex:true}})</script>`,
		`<script>navigator.requestMIDIAccess({sysex:true, sysex:false})</script>`,
		`<script>navigator.requestMIDIAccess({sysex:true, ...opts})</script>`,
		`<script>navigator.requestMIDIAccess({sysex:opts.flag})</script>`,
		`<script>navigator.requestMIDIAccess({[sysex]:true})</script>`,
	}
	for _, body := range quiet {
		got := w33Verdicts(body, w33HTTPS)
		if got[VerdictSysex] != 0 || got[VerdictRequestAccess] != 1 {
			t.Errorf("sysex FP %q: %v", body, got)
		}
	}
	loud := []string{
		`<script>navigator.requestMIDIAccess({sysex:false, sysex:true})</script>`,
		`<script>navigator.requestMIDIAccess({...opts, sysex:true})</script>`,
		`<script>navigator.requestMIDIAccess({['sysex']:true})</script>`,
		`<script>navigator.requestMIDIAccess({'sysex':!0})</script>`,
	}
	for _, body := range loud {
		if got := w33Verdicts(body, w33HTTPS); got[VerdictSysex] != 1 {
			t.Errorf("sysex shape %q: %v", body, got)
		}
	}
}

func TestWave33InertContexts(t *testing.T) {
	inert := []string{
		`<textarea><script>navigator.requestMIDIAccess({sysex:true})</script></textarea>`,
		`<template><script>navigator.requestMIDIAccess({sysex:true})</script></template>`,
		`<div once="navigator.requestMIDIAccess({sysex:true})"></div>`,
		"<script><!-- navigator.requestMIDIAccess()\n</script>",
		`<script>function f(){return /navigator.requestMIDIAccess()/.test(s)}</script>`,
		`<script>'requestMIDIAccess' in navigator.foo</script>`,
		// The API lives on navigator; a window feature
		// test is always false and stays inert.
		`<script>'requestMIDIAccess' in window</script>`,
	}
	for _, body := range inert {
		if got := w33Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("inert/lookalike flagged %q: %v", body, got)
		}
	}
	got := w33Verdicts(`<script>const m = await navigator.requestMIDIAccess().foo; m.onstatechange = f</script>`, w33HTTPS)
	if got[VerdictRequestAccess] != 1 || got[VerdictStateChange] != 0 {
		t.Errorf("member-bound instance: %v", got)
	}
	// Same instance assigned twice counts its handler once.
	got = w33Verdicts(`<script>let m = await navigator.requestMIDIAccess(); m = await navigator.requestMIDIAccess(); m.onstatechange = f</script>`, w33HTTPS)
	if got[VerdictStateChange] != 1 {
		t.Errorf("instance dedupe: %v", got)
	}
}

func TestWave33QualifiedSpellings(t *testing.T) {
	for _, body := range []string{
		`<script>navigator?.['requestMIDIAccess']?.()</script>`,
		`<script>navigator['requestMIDI'+'Access']()</script>`,
		`<script>'requestMIDIAccess' in (window.navigator)</script>`,
		`<script>const req = navigator.requestMIDIAccess; req()</script>`,
		`<script>const {requestMIDIAccess: req} = navigator; req()</script>`,
	} {
		if got := w33Verdicts(body, w33HTTPS); got[VerdictRequestAccess] != 1 {
			t.Errorf("request shape %q: %v", body, got)
		}
	}
	if got := w33Verdicts(`<script>const {requestMIDIAccess} = navigator; requestMIDIAccess({sysex:true})</script>`, w33HTTPS); got[VerdictSysex] != 1 {
		t.Errorf("destructured sysex: %v", got)
	}
	if got := w33Verdicts(`<script>const {requestMIDIAccess: req} = foo.navigator; req()</script>`, w33HTTPS); len(got) != 0 {
		t.Errorf("lookalike destructure flagged: %v", got)
	}
}

func TestWave33LoopbackAggregationSecrets(t *testing.T) {
	body := `<script>navigator.requestMIDIAccess()</script>`
	for _, u := range []string{"http://ｌocalhost/x", "http://app。localhost/x", "http://0177.0.0.1/x"} {
		got := w33Verdicts(body, u)
		if got[VerdictRequestAccess] != 1 || got[VerdictInsecureContext] != 0 {
			t.Errorf("loopback %s: %v", u, got)
		}
	}
	secret := "SECRETTOKEN1234567890"
	mk := func() []models.Exchange {
		return []models.Exchange{
			{IdentityLabel: " alice ", Method: " get ", Status: 200,
				URL:          "https://app.example.test/x?token=" + secret,
				ResponseBody: `<script>navigator.requestMIDIAccess({note:'` + secret + `'})</script>`},
			{IdentityLabel: "alice", Method: "GET", Status: 201,
				URL:          "https://app.example.test/x",
				ResponseBody: body},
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
	for _, body := range []string{"", "<script>", "<script>navigator.requestMIDIAccess({sysex:", "\xff\xfe<script>"} {
		_ = w33Verdicts(body, w33HTTPS)
	}
	if got := w33Verdicts(`<script>navigator.requestMIDIAccess()</script>`, "://bad"); len(got) != 0 {
		t.Errorf("bad url flagged: %v", got)
	}
	if got := w33Verdicts("<script>navigator.requestMIDI\\u0041ccess()</script>", w33HTTPS); got[VerdictRequestAccess] != 1 {
		t.Errorf("escape spelling hidden by prefilter: %v", got)
	}
}
