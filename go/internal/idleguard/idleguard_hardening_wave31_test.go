package idleguard

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 31 FP-killer hardening: inert contexts, shadowed
// IdleDetector, alias order/reassignment/chains,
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
		`<textarea><script>new IdleDetector()</script></textarea>`,
		`<template><script>new IdleDetector()</script></template>`,
		`<noscript><script>new IdleDetector()</script></noscript>`,
		`<div once="new IdleDetector()"></div>`,
		`<div only="new IdleDetector()"></div>`,
		"<script><!-- new IdleDetector()\n</script>",
		`<script>class IdleDetector {} new IdleDetector()</script>`,
		`<script>const IdleDetector = Fake; new IdleDetector()</script>`,
		`<script>function f(IdleDetector){ return new IdleDetector() }</script>`,
		`<script>const IdleDetector = Fake; typeof IdleDetector</script>`,
		`<script>'IdleDetector' in window.foo</script>`,
	}
	for _, body := range inert {
		if got := w31Verdicts(body, w31HTTPS); len(got) != 0 {
			t.Errorf("inert context flagged %q: %v", body, got)
		}
	}
	live := []string{
		`<script>class IdleDetector {} new window.IdleDetector()</script>`,
		`<script>const IdleDetector = window.IdleDetector; new IdleDetector()</script>`,
		`<script>'IdleDetector' in (window)</script>`,
		`<script>x++ / 2; new IdleDetector(); y = a / b;</script>`,
	}
	for _, body := range live {
		if got := w31Verdicts(body, w31HTTPS); got[VerdictDetector] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
}

func TestWave31AliasShapes(t *testing.T) {
	detector := []string{
		`<script>const D = IdleDetector; const E = D; new E()</script>`,
		`<script>const {IdleDetector: D} = window; new D()</script>`,
		`<script>const {gpu, IdleDetector: D} = window; new D()</script>`,
		`<script>const D = window?.['IdleDetector']; new D()</script>`,
		`<script>const D = IdleDetector; Reflect.construct(D, [])</script>`,
		`<script>new window['Idle'+'Detector']()</script>`,
	}
	for _, body := range detector {
		if got := w31Verdicts(body, w31HTTPS); got[VerdictDetector] != 1 {
			t.Errorf("detector shape %q: %v", body, got)
		}
	}
	if got := w31Verdicts(`<script>const D = IdleDetector; D.requestPermission()</script>`, w31HTTPS); got[VerdictPermission] != 1 {
		t.Errorf("permission via alias: %v", got)
	}
	if got := w31Verdicts(`<script>IdleDetector.requestPermission.call(IdleDetector)</script>`, w31HTTPS); got[VerdictPermission] != 1 {
		t.Errorf("permission call/apply: %v", got)
	}
	start := []string{
		`<script>const D = IdleDetector; const d = new D(); d.start()</script>`,
		`<script>const d = new IdleDetector(); const e = d; e.start()</script>`,
		`<script>const d = new IdleDetector(); d.start.call(d)</script>`,
	}
	for _, body := range start {
		if got := w31Verdicts(body, w31HTTPS); got[VerdictStart] != 1 {
			t.Errorf("start shape %q: %v", body, got)
		}
	}
}

func TestWave31AliasOrderAndReassignment(t *testing.T) {
	inert := []string{
		`<script>new D(); const D = window.IdleDetector</script>`,
		`<script>let D = window.IdleDetector; D = Fake; new D()</script>`,
		`<script>let D = window.IdleDetector; D += 1; new D()</script>`,
		`<script>foo.D = window.IdleDetector; new D()</script>`,
		`<script>d.start(); const d = new IdleDetector()</script>`,
		`<script>let d = new IdleDetector(); d = {}; d.start()</script>`,
	}
	for _, body := range inert {
		got := w31Verdicts(body, w31HTTPS)
		// The construction itself may still inventory;
		// the stale alias/instance use must not.
		if strings.Contains(body, "new D()") && got[VerdictDetector] != 0 {
			t.Errorf("stale alias flagged %q: %v", body, got)
		}
		if strings.Contains(body, ".start()") && got[VerdictStart] != 0 {
			t.Errorf("stale instance flagged %q: %v", body, got)
		}
	}
	live := `<script>const D = window.IdleDetector; new D(); new D()</script>`
	if got := w31Verdicts(live, w31HTTPS); got[VerdictDetector] != 2 {
		t.Errorf("alias reuse: %v", got)
	}
	chained := `<script>const E = D = IdleDetector; new E(); new D()</script>`
	if got := w31Verdicts(chained, w31HTTPS); got[VerdictDetector] != 2 {
		t.Errorf("chained assignment: %v", got)
	}
}

func TestWave31StressBounds(t *testing.T) {
	nested := "<script>const s=" + strings.Repeat("`${", 2000) + "1" +
		strings.Repeat("}`", 2000) + ";new IdleDetector()</script>"
	if got := w31Verdicts(nested, w31HTTPS); got[VerdictDetector] != 1 {
		t.Errorf("nested templates: %v", got)
	}
	var b strings.Builder
	b.WriteString("<script>")
	for i := 0; i < 4000; i++ {
		fmt.Fprintf(&b, "const D%d=IdleDetector;", i)
	}
	b.WriteString("new D3999()</script>")
	if got := w31Verdicts(b.String(), w31HTTPS); got[VerdictDetector] != 1 {
		t.Errorf("alias stress: %v", got)
	}
	benign := "<script>" + strings.Repeat("render(item);", 16000) + "</script>"
	if got := w31Verdicts(benign, w31HTTPS); len(got) != 0 {
		t.Errorf("benign huge body flagged: %v", got)
	}
}

func TestWave31LoopbackSecretsDeterminism(t *testing.T) {
	body := `<script>new IdleDetector()</script>`
	for _, u := range []string{
		"http://127.0.0.1./x", "http://0177.0.0.1/x",
		"http://[::ffff:127.0.0.1]/x", "http://%6cocalhost/x",
	} {
		got := w31Verdicts(body, u)
		if got[VerdictDetector] != 1 || got[VerdictInsecureContext] != 0 {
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
