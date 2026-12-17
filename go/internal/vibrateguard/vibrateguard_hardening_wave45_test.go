package vibrateguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 45: inert contexts, handler allowlist, qualified/
// bracket/alias spellings, shadowed navigator, loopback.

const wave45Call = `<script>navigator.vibrate(200)</script>`

func wave45Verdicts(body string) []Entry {
	return Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
}

func TestWave45InertContexts(t *testing.T) {
	inert := []string{
		`<template>` + wave45Call + `</template>`,
		`<template><template>` + wave45Call + `</template></template>`,
		`<textarea>` + wave45Call + `</textarea>`,
		`<title>` + wave45Call + `</title>`,
		`<style>` + wave45Call + `</style>`,
		`<noscript>` + wave45Call + `</noscript>`,
		`<xmp>` + wave45Call + `</xmp>`,
		`<plaintext>` + wave45Call,
		`<div once="navigator.vibrate(200)"></div>`,
		`<div onbanana="navigator.vibrate(200)"></div>`,
		`<div data-onclick="navigator.vibrate(200)"></div>`,
		`<script>// navigator.vibrate(200)</script>`,
		`<script>var s = "navigator.vibrate(200)";</script>`,
		`<script>return /navigator.vibrate(/;</script>`,
		`<script>const navigator = {vibrate(){}}; navigator.vibrate(200)</script>`,
		`<script>function f(navigator){ navigator.vibrate(200) }</script>`,
		`<script>foo.navigator.vibrate(200)</script>`,
		`<script>navigator.vibrate2(200)</script>`,
		`<script>var v = navigator.vibrate;</script>`,
	}
	for _, body := range inert {
		if out := wave45Verdicts(body); len(out) != 0 {
			t.Fatalf("inert/lookalike flagged: %q -> %+v", body, out)
		}
	}
	// Live call after an inert context still counts.
	out := wave45Verdicts(`<template><p>x</p></template>` + wave45Call)
	if len(out) != 1 || out[0].Verdict != VerdictVibrate {
		t.Fatalf("live call after template missed: %+v", out)
	}
}

func TestWave45QualifiedSpellings(t *testing.T) {
	live := []string{
		`<script>window.navigator.vibrate(200)</script>`,
		`<script>globalThis.navigator.vibrate(200)</script>`,
		`<script>navigator['vibrate'](200)</script>`,
		`<script>navigator['vib'+'rate'](200)</script>`,
		`<script>window?.['navigator']?.vibrate?.(200)</script>`,
		`<script>navigator?.vibrate(200)</script>`,
		`<script>nav\u0069gator.vibrate(200)</script>`,
		`<script>navigator.vibrate.call(navigator, 200)</script>`,
		`<button onclick="navigator.vibrate(200)">x</button>`,
		`<script onload="navigator.vibrate(200)"></script>`,
		`<script>const n = navigator; n.vibrate(200)</script>`,
		`<script>const {vibrate} = navigator; vibrate(200)</script>`,
		`<script>const navigator2 = window.navigator; navigator2.vibrate(200)</script>`,
	}
	for _, body := range live {
		out := wave45Verdicts(body)
		if len(out) != 1 || out[0].Verdict != VerdictVibrate {
			t.Fatalf("live spelling missed: %q -> %+v", body, out)
		}
	}
	// Alias after reassignment / use-before-assign stays quiet.
	quiet := []string{
		`<script>let n = navigator; n = fake; n.vibrate(200)</script>`,
		`<script>n.vibrate(200); const n = navigator;</script>`,
		`<script>const n = foo.navigator; n.vibrate(200)</script>`,
	}
	for _, body := range quiet {
		if out := wave45Verdicts(body); len(out) != 0 {
			t.Fatalf("dead alias flagged: %q -> %+v", body, out)
		}
	}
}

func TestWave45LoopbackSpellings(t *testing.T) {
	for _, u := range []string{
		"http://127.1/x", "http://0x7f000001/x", "http://2130706433/x",
		"http://[::1]/x", "http://localhost./x", "http://app.localhost/x",
		"http://0177.0.0.1/x",
	} {
		out := Analyze([]models.Exchange{ex(u, wave45Call)})
		if len(out) != 1 || out[0].Loud {
			t.Fatalf("loopback %s must be quiet: %+v", u, out)
		}
	}
	out := Analyze([]models.Exchange{ex("http://app.example.test/x", wave45Call)})
	if len(out) != 1 || !out[0].Loud || out[0].Verdict != VerdictInsecureContext {
		t.Fatalf("public http must be loud: %+v", out)
	}
}

func TestWave45PaddingSecretsDeterminism(t *testing.T) {
	mk := func(id, method string) models.Exchange {
		e := ex("https://app.example.test/x;jsessionid=SHORTSECRET", wave45Call)
		e.IdentityLabel, e.Method = id, method
		return e
	}
	out := Analyze([]models.Exchange{
		mk(" alice ", " get "), mk("alice\nFAKE", "G ET"), mk("alice\u200b", "GET"),
	})
	if len(out) != 1 || out[0].Method != "GET" || out[0].Hits != 3 {
		t.Fatalf("padding must aggregate: %+v", out)
	}
	if !reflect.DeepEqual(out[0].Identities, []string{"alice"}) {
		t.Fatalf("identities=%q", out[0].Identities)
	}
	if strings.Contains(out[0].Detail(), "SHORTSECRET") ||
		strings.Contains(out[0].Detail(), "\n") ||
		strings.Contains(out[0].Template, "SHORTSECRET") {
		t.Fatalf("leak/injection: %+v %q", out[0], out[0].Detail())
	}
	in := []models.Exchange{
		ex("https://app.example.test/a", wave45Call),
		ex("http://app.example.test/b", wave45Call),
	}
	if a, b := Analyze(in), Analyze([]models.Exchange{in[1], in[0]}); !reflect.DeepEqual(a, b) {
		t.Fatalf("order changed output:\n%+v\n%+v", a, b)
	}
	if Analyze(nil) == nil || len(Analyze(nil)) != 0 {
		t.Fatal("nil input must give empty non-nil")
	}
}

func TestWave45HugeAndMalformed(t *testing.T) {
	// Huge benign body: keyword prefilter keeps it cheap;
	// exact result is no entries.
	body := "<script>" + strings.Repeat("var x = 1; ", 30000) + "</script>"
	if out := wave45Verdicts(body); len(out) != 0 {
		t.Fatalf("huge benign flagged: %+v", out)
	}
	// Nested templates do not blow up.
	body = "<script>" + strings.Repeat("`a${", 2000) + "navigator.vibrate(1)" +
		strings.Repeat("}`", 2000) + "</script>"
	_ = wave45Verdicts(body)
	for _, body := range []string{"", "<", "<script", "<script>navigator.", "\x00\xff"} {
		_ = wave45Verdicts(body)
	}
}
