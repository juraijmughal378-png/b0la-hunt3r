package webnnguard

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 31 FP-killer hardening: inert contexts, shadowed
// navigator/MLGraphBuilder, alias order/reassignment/
// chains, destructure spellings, stress, secrets.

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
		`<textarea><script>navigator.ml.createContext()</script></textarea>`,
		`<template><script>navigator.ml.createContext()</script></template>`,
		`<noscript><script>new MLGraphBuilder(ctx)</script></noscript>`,
		`<div once="navigator.ml.createContext()"></div>`,
		`<div only="new MLGraphBuilder(ctx)"></div>`,
		"<script><!-- navigator.ml.createContext()\n</script>",
		`<script>const navigator = fake; navigator.ml.createContext()</script>`,
		`<script>class MLGraphBuilder {} new MLGraphBuilder(ctx)</script>`,
		`<script>const MLGraphBuilder = Fake; new MLGraphBuilder(ctx)</script>`,
		`<script>'MLGraphBuilder' in window.foo</script>`,
	}
	for _, body := range inert {
		if got := w31Verdicts(body, w31HTTPS); len(got) != 0 {
			t.Errorf("inert context flagged %q: %v", body, got)
		}
	}
	live := []string{
		`<script>const navigator = fake; window.navigator.ml.createContext()</script>`,
		`<script>class MLGraphBuilder {} new window.MLGraphBuilder(ctx)</script>`,
		`<script>'MLGraphBuilder' in (window)</script>`,
	}
	for _, body := range live {
		got := w31Verdicts(body, w31HTTPS)
		if got[VerdictCreateContext]+got[VerdictGraphBuilder] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
}

func TestWave31AliasShapes(t *testing.T) {
	ctx := []string{
		`<script>const {gpu, ml} = navigator; ml.createContext()</script>`,
		`<script>const {ml, gpu} = navigator; ml.createContext()</script>`,
		`<script>const {gpu, ml: m} = window.navigator; m.createContext()</script>`,
		`<script>const ml = navigator.ml; const m2 = ml; m2.createContext()</script>`,
		`<script>navigator.ml.createContext.call(navigator.ml)</script>`,
		`<script>navigator['m'+'l'].createContext()</script>`,
	}
	for _, body := range ctx {
		if got := w31Verdicts(body, w31HTTPS); got[VerdictCreateContext] != 1 {
			t.Errorf("ctx shape %q: %v", body, got)
		}
	}
	tensor := []string{
		`<script>const ml = navigator.ml; const ctx = await ml.createContext(); ctx.createTensor({})</script>`,
		`<script>const {ml} = navigator; const ctx = await ml.createContext(); ctx.createTensor({})</script>`,
		`<script>const ctx = await navigator.ml.createContext(); const c2 = ctx; c2.createTensor({})</script>`,
	}
	for _, body := range tensor {
		if got := w31Verdicts(body, w31HTTPS); got[VerdictCreateTensor] != 1 {
			t.Errorf("tensor shape %q: %v", body, got)
		}
	}
	builder := []string{
		`<script>const {MLGraphBuilder: B} = window; new B(ctx)</script>`,
		`<script>const B = MLGraphBuilder; const C = B; new C(ctx)</script>`,
		`<script>new window['MLGraph'+'Builder'](ctx)</script>`,
	}
	for _, body := range builder {
		if got := w31Verdicts(body, w31HTTPS); got[VerdictGraphBuilder] != 1 {
			t.Errorf("builder shape %q: %v", body, got)
		}
	}
}

func TestWave31AliasOrderAndReassignment(t *testing.T) {
	inert := []string{
		`<script>ml.createContext(); const ml = navigator.ml</script>`,
		`<script>let ml = navigator.ml; ml = fake; ml.createContext()</script>`,
		`<script>let ml = navigator.ml; ml += 1; ml.createContext()</script>`,
		`<script>foo.ml = navigator.ml; ml.createContext()</script>`,
		`<script>ctx.createTensor({}); const ctx = await navigator.ml.createContext()</script>`,
		`<script>let ctx = await navigator.ml.createContext(); ctx = {}; ctx.createTensor({})</script>`,
	}
	for i, body := range inert {
		got := w31Verdicts(body, w31HTTPS)
		// First four: stale ml alias. Last two: stale
		// ctx (the direct createContext still counts).
		if i < 4 && got[VerdictCreateContext] != 0 {
			t.Errorf("stale ml alias flagged %q: %v", body, got)
		}
		if i >= 4 && got[VerdictCreateTensor] != 0 {
			t.Errorf("stale ctx flagged %q: %v", body, got)
		}
	}
	live := `<script>const ml = navigator.ml; ml.createContext(); ml.createContext()</script>`
	if got := w31Verdicts(live, w31HTTPS); got[VerdictCreateContext] != 2 {
		t.Errorf("alias reuse: %v", got)
	}
}

func TestWave31StressBounds(t *testing.T) {
	nested := "<script>const s=" + strings.Repeat("`${", 2000) + "1" +
		strings.Repeat("}`", 2000) + ";navigator.ml.createContext()</script>"
	if got := w31Verdicts(nested, w31HTTPS); got[VerdictCreateContext] != 1 {
		t.Errorf("nested templates: %v", got)
	}
	var b strings.Builder
	b.WriteString("<script>")
	for i := 0; i < 4000; i++ {
		fmt.Fprintf(&b, "const ml%d=navigator.ml;", i)
	}
	b.WriteString("ml3999.createContext()</script>")
	if got := w31Verdicts(b.String(), w31HTTPS); got[VerdictCreateContext] != 1 {
		t.Errorf("alias stress: %v", got)
	}
	benign := "<script>" + strings.Repeat("render(item);", 16000) + "</script>"
	if got := w31Verdicts(benign, w31HTTPS); len(got) != 0 {
		t.Errorf("benign huge body flagged: %v", got)
	}
}

func TestWave31LoopbackSecretsDeterminism(t *testing.T) {
	body := `<script>navigator.ml.createContext()</script>`
	for _, u := range []string{
		"http://127.0.0.1./x", "http://0177.0.0.1/x",
		"http://[::ffff:127.0.0.1]/x", "http://%6cocalhost/x",
	} {
		got := w31Verdicts(body, u)
		if got[VerdictCreateContext] != 1 || got[VerdictInsecureContext] != 0 {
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
