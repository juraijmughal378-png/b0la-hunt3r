package pipguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 31 FP-killer hardening: inert contexts, shadowed
// document, bracket-concat/call-apply spellings, regex
// vs division, nested-template and prefilter stress,
// loopback/secret/determinism.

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
		`<textarea><script>v.requestPictureInPicture()</script></textarea>`,
		`<title><script>v.requestPictureInPicture()</script></title>`,
		`<style><script>v.requestPictureInPicture()</script></style>`,
		`<template><script>v.requestPictureInPicture()</script></template>`,
		`<noscript><script>v.requestPictureInPicture()</script></noscript>`,
		`<xmp><script>v.requestPictureInPicture()</script></xmp>`,
		`<plaintext><script>v.requestPictureInPicture()</script>`,
		`<div once="v.requestPictureInPicture()"></div>`,
		`<div only="v.requestPictureInPicture()"></div>`,
		"<script><!-- v.requestPictureInPicture()\n</script>",
		`<script>function f(){return /v.requestPictureInPicture()/.test(s)}</script>`,
		`<script>const document = fake; document.exitPictureInPicture()</script>`,
		`<script>function f(document){ document.exitPictureInPicture() }</script>`,
	}
	for _, body := range inert {
		if got := w31Verdicts(body, w31HTTPS); len(got) != 0 {
			t.Errorf("inert context flagged %q: %v", body, got)
		}
	}
	live := []string{
		`<textarea>x</textarea><script>v.requestPictureInPicture()</script>`,
		`<script>x++ / 2; v.requestPictureInPicture(); y = a / b;</script>`,
		`<script>const document = fake; window.document.exitPictureInPicture()</script>`,
		`<script>const document = window.document; document.exitPictureInPicture()</script>`,
	}
	for _, body := range live {
		got := w31Verdicts(body, w31HTTPS)
		if got[VerdictRequest]+got[VerdictExit] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
}

func TestWave31QualifiedSpellings(t *testing.T) {
	for _, body := range []string{
		`<script>v['request'+'PictureInPicture']()</script>`,
		`<script>v?.['requestPictureInPicture']?.()</script>`,
		`<script>v.requestPictureInPicture.call(v)</script>`,
		`<script>v.requestPictureInPicture.apply(v, [])</script>`,
	} {
		if got := w31Verdicts(body, w31HTTPS); got[VerdictRequest] != 1 {
			t.Errorf("request shape %q: %v", body, got)
		}
	}
	for _, body := range []string{
		`<script>document['exit'+'PictureInPicture']()</script>`,
		`<script>window?.document?.exitPictureInPicture?.()</script>`,
		`<script>document.exitPictureInPicture.call(document)</script>`,
	} {
		if got := w31Verdicts(body, w31HTTPS); got[VerdictExit] != 1 {
			t.Errorf("exit shape %q: %v", body, got)
		}
	}
	// A bare .call reference without invocation is inert.
	if got := w31Verdicts(`<script>v.requestPictureInPicture.call</script>`, w31HTTPS); len(got) != 0 {
		t.Errorf("uncalled .call flagged: %v", got)
	}
}

func TestWave31StressBounds(t *testing.T) {
	nested := "<script>const s=" + strings.Repeat("`${", 2000) + "1" +
		strings.Repeat("}`", 2000) + ";v.requestPictureInPicture()</script>"
	if got := w31Verdicts(nested, w31HTTPS); got[VerdictRequest] != 1 {
		t.Errorf("nested templates: %v", got)
	}
	benign := "<script>" + strings.Repeat("render(item);", 16000) + "</script>"
	if got := w31Verdicts(benign, w31HTTPS); len(got) != 0 {
		t.Errorf("benign huge body flagged: %v", got)
	}
	many := strings.Repeat(`<script>v.requestPictureInPicture()</script>`, 2000)
	if got := w31Verdicts(many, w31HTTPS); got[VerdictRequest] != 2000 {
		t.Errorf("many snippets: %v", got)
	}
}

func TestWave31LoopbackAndSchemeForms(t *testing.T) {
	body := `<script>v.requestPictureInPicture()</script>`
	for _, u := range []string{
		"http://127.0.0.1./x", "http://0177.0.0.1/x",
		"http://[::ffff:127.0.0.1]/x", "http://%6cocalhost/x",
	} {
		got := w31Verdicts(body, u)
		if got[VerdictRequest] != 1 || got[VerdictInsecureContext] != 0 {
			t.Errorf("loopback %s: %v", u, got)
		}
	}
	for _, u := range []string{
		"ht\ttp://app.example.test/x",
		`http:\\app.example.test\x`,
		"  http://app.example.test/x",
	} {
		if got := w31Verdicts(body, u); got[VerdictInsecureContext] != 1 {
			t.Errorf("browser-normalised http %q: %v", u, got)
		}
	}
}

func TestWave31SecretsPaddingDeterminism(t *testing.T) {
	secret := strings.Repeat("ab12", 8)
	body := `<script>v.requestPictureInPicture()</script>`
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
	if got := w31Verdicts(body, "://bad"); len(got) != 0 {
		t.Fatalf("malformed url: %v", got)
	}
}
