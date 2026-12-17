package syncguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 33 FP-killer hardening: periodicSync needs the
// same registration evidence as sync, ready-chain needs
// navigator, tracked assignment must bind the
// registration itself, member feature receivers,
// shadowed managers, inert containers, bracket-concat
// spellings, fullwidth loopback, aggregation/secrets.

func w33Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w33HTTPS = "https://app.example.test/x"

func TestWave33ReceiverEvidence(t *testing.T) {
	inert := []string{
		`<script>foo.periodicSync.register('x')</script>`,
		`<script>queue.periodicSync.register('x')</script>`,
		`<script>(await foo.serviceWorker.ready).sync.register('x')</script>`,
		`<script>(await xserviceWorker.ready).sync.register('x')</script>`,
		`<script>const r = navigator.serviceWorker.ready.foo; r.sync.register('x')</script>`,
		`<script>const r = navigator.serviceWorker.ready.then(f); r.sync.register('x')</script>`,
		`<script>const r = await navigator.serviceWorker.register('/sw.js').foo; r.sync.register('x')</script>`,
		`<script>'SyncManager' in window.foo</script>`,
		`<script>class SyncManager{}; const x = SyncManager;</script>`,
	}
	for _, body := range inert {
		if got := w33Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", body, got)
		}
	}
	if got := w33Verdicts(`<script>class SyncManager{}; const x = window.SyncManager;</script>`, w33HTTPS); got[VerdictManager] != 1 {
		t.Errorf("qualified manager under shadow: %v", got)
	}
}

func TestWave33InertContexts(t *testing.T) {
	inert := []string{
		`<textarea><script>reg.sync.register('x')</script></textarea>`,
		`<template><script>reg.periodicSync.register('x')</script></template>`,
		`<noscript><script>reg.sync.register('x')</script></noscript>`,
		`<div once="reg.sync.register('x')"></div>`,
		"<script><!-- reg.sync.register('x')\n</script>",
		`<script>function f(){return /reg.sync.register('x')/.test(s)}</script>`,
	}
	for _, body := range inert {
		if got := w33Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("inert flagged %q: %v", body, got)
		}
	}
	if got := w33Verdicts(`<button onclick="reg.sync.register('x')">x</button>`, w33HTTPS); got[VerdictRegister] != 1 {
		t.Errorf("live handler: %v", got)
	}
}

func TestWave33QualifiedSpellings(t *testing.T) {
	for _, body := range []string{
		`<script>(await navigator.serviceWorker.ready).periodicSync.register('x')</script>`,
		`<script>registration.periodicSync.register('x')</script>`,
		`<script>const r = await navigator.serviceWorker.ready; r.periodicSync.register('x')</script>`,
	} {
		if got := w33Verdicts(body, w33HTTPS); got[VerdictPeriodicRegister] != 1 {
			t.Errorf("periodic shape %q: %v", body, got)
		}
	}
	for _, body := range []string{
		`<script>(await window.navigator.serviceWorker.ready).sync.register('x')</script>`,
		`<script>'SyncManager' in (window)</script>`,
		`<script>reg?.['sync']?.['reg'+'ister']?.('x')</script>`,
	} {
		got := w33Verdicts(body, w33HTTPS)
		if got[VerdictRegister]+got[VerdictManager] != 1 {
			t.Errorf("shape %q: %v", body, got)
		}
	}
}

func TestWave33LoopbackAggregationSecrets(t *testing.T) {
	body := `<script>reg.sync.register('x')</script>`
	for _, u := range []string{"http://ｌocalhost/x", "http://app。localhost/x", "http://0177.0.0.1/x"} {
		got := w33Verdicts(body, u)
		if got[VerdictRegister] != 1 || got[VerdictInsecureContext] != 0 {
			t.Errorf("loopback %s: %v", u, got)
		}
	}
	secret := "SECRETTOKEN1234567890"
	mk := func() []models.Exchange {
		return []models.Exchange{
			{IdentityLabel: " alice ", Method: " get ", Status: 200,
				URL:          "https://app.example.test/x?token=" + secret,
				ResponseBody: `<script>reg.sync.register('` + secret + `')</script>`},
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
	for _, body := range []string{"", "<script>", "<script>reg.sync.register(", "\xff\xfe<script>"} {
		_ = w33Verdicts(body, w33HTTPS)
	}
	if got := w33Verdicts(`<script>reg.sync.register('x')</script>`, "://bad"); len(got) != 0 {
		t.Errorf("bad url flagged: %v", got)
	}
	if got := w33Verdicts("<script>reg.sync.reg\\u0069ster('x')</script>", w33HTTPS); got[VerdictRegister] != 1 {
		t.Errorf("escape spelling hidden by prefilter: %v", got)
	}
}
