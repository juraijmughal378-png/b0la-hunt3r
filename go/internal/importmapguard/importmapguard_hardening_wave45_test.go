package importmapguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 45: inert contexts, loopback http, identity/method
// padding, exact JSON keys, target spellings.

const wave45Map = `<script type="importmap">{"imports":{"vue":"http://cdn.example.test/vue.js"}}</script>`

func TestWave45InertContexts(t *testing.T) {
	inert := []string{
		`<template>` + wave45Map + `</template>`,
		`<template><template>` + wave45Map + `</template></template>`,
		`<textarea>` + wave45Map + `</textarea>`,
		`<title>` + wave45Map + `</title>`,
		`<style>` + wave45Map + `</style>`,
		`<noscript>` + wave45Map + `</noscript>`,
		`<xmp>` + wave45Map + `</xmp>`,
		`<svg>` + wave45Map + `</svg>`,
		`<div title="` + strings.ReplaceAll(wave45Map, `"`, `'`) + `"></div>`,
		`<plaintext>` + wave45Map,
		`<!-->` + `<p>x</p>`,
	}
	for _, body := range inert {
		if out := Analyze([]models.Exchange{page("https://app.example.test/app", body)}); len(out) != 0 {
			t.Fatalf("inert context flagged: %q -> %+v", body, out)
		}
	}
	// Live map after an inert context still counts.
	body := `<template><p>x</p></template>` + wave45Map
	out := Analyze([]models.Exchange{page("https://app.example.test/app", body)})
	if len(out) != 1 || !out[0].Loud {
		t.Fatalf("live map after template missed: %+v", out)
	}
	// Abrupt comment close does not swallow the live map.
	out = Analyze([]models.Exchange{page("https://app.example.test/app", `<!-->`+wave45Map)})
	if len(out) != 1 || !out[0].Loud {
		t.Fatalf("map after abrupt comment missed: %+v", out)
	}
}

func TestWave45LoopbackHTTPQuiet(t *testing.T) {
	quiet := []struct{ pageURL, target string }{
		{"https://app.example.test/app", "http://127.0.0.1:8080/lib.js"},
		{"https://app.example.test/app", "http://localhost/lib.js"},
		{"https://app.example.test/app", "http://127.1/lib.js"},
		{"https://app.example.test/app", "http://[::1]/lib.js"},
		{"http://localhost:3000/app", "/lib.js"},
		{"http://127.0.0.1/app", "./lib.js"},
	}
	for _, c := range quiet {
		body := `<script type="importmap">{"imports":{"x":"` + c.target + `"}}</script>`
		out := Analyze([]models.Exchange{page(c.pageURL, body)})
		for _, e := range out {
			if e.Loud {
				t.Fatalf("loopback %s on %s loud: %+v", c.target, c.pageURL, out)
			}
		}
		if len(out) != 1 {
			t.Fatalf("loopback %s on %s entries=%+v", c.target, c.pageURL, out)
		}
	}
	// Public http stays loud, lookalike loopback name too.
	for _, target := range []string{"http://cdn.example.test/lib.js", "http://127.0.0.1.evil.example/lib.js", "http://localhost.evil.example/lib.js"} {
		body := `<script type="importmap">{"imports":{"x":"` + target + `"}}</script>`
		out := Analyze([]models.Exchange{page("https://app.example.test/app", body)})
		if len(out) != 1 || !out[0].Loud {
			t.Fatalf("public http %s must stay loud: %+v", target, out)
		}
	}
}

func TestWave45IdentityMethodPadding(t *testing.T) {
	mk := func(id, method string) models.Exchange {
		e := page("https://app.example.test/app", wave45Map)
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
	if strings.Contains(out[0].Detail(), "\n") || strings.Contains(out[0].Detail(), "FAKE") {
		t.Fatalf("detail injection: %q", out[0].Detail())
	}
	// Template controls/matrix never print.
	e := page("https://app.example.test/app%0aFAKE;jsessionid=SHORTSECRET", wave45Map)
	out = Analyze([]models.Exchange{e})
	if len(out) != 1 || strings.ContainsAny(out[0].Template, "\n\r") ||
		strings.Contains(out[0].Template, "SHORTSECRET") {
		t.Fatalf("template=%+v", out)
	}
}

func TestWave45ExactJSONKeys(t *testing.T) {
	// Browsers read exact keys; Go's case-insensitive
	// decoding must not invent a map from "Imports".
	for _, body := range []string{
		`<script type="importmap">{"Imports":{"x":"http://cdn.example.test/lib.js"}}</script>`,
		`<script type="importmap">{"IMPORTS":{"x":"data:text/javascript,alert(1)"}}</script>`,
		`<script type="importmap">{"Scopes":{"/":{"x":"http://cdn.example.test/lib.js"}}}</script>`,
	} {
		if out := Analyze([]models.Exchange{page("https://app.example.test/app", body)}); len(out) != 0 {
			t.Fatalf("case-variant key invented a map: %q -> %+v", body, out)
		}
	}
	// Exact keys still judge, scopes included.
	body := `<script type="importmap">{"scopes":{"/admin/":{"x":"http://cdn.example.test/lib.js"}}}</script>`
	out := Analyze([]models.Exchange{page("https://app.example.test/app", body)})
	if len(out) != 1 || !out[0].Loud || out[0].Shapes[0] != "scopes:http:cross-origin" {
		t.Fatalf("scopes map: %+v", out)
	}
}

func TestWave45TargetSpellings(t *testing.T) {
	cases := []struct {
		target  string
		verdict string
		loud    bool
	}{
		{"https:cdn.example.test/lib.js", VerdictCrossOriginTarget, false},
		{"//cdn.example.test/lib.js", VerdictCrossOriginTarget, false},
		{"DATA:text/javascript,alert(1)", VerdictOpaqueTarget, true},
		{"blob:https://app.example.test/1234", VerdictOpaqueTarget, true},
		{"./lib.js", VerdictSameOriginTarget, false},
		{"../lib.js", VerdictSameOriginTarget, false},
		{"bare-specifier", VerdictMalformed, false},
		{"", VerdictMalformed, false},
		{"#fragment", VerdictMalformed, false},
	}
	for _, c := range cases {
		body := `<script type="importmap">{"imports":{"x":"` + c.target + `"}}</script>`
		out := Analyze([]models.Exchange{page("https://app.example.test/app", body)})
		if len(out) != 1 || out[0].Verdict != c.verdict || out[0].Loud != c.loud {
			t.Fatalf("target %q: %+v", c.target, out)
		}
	}
	// Determinism under reversal; nil input.
	in := []models.Exchange{
		page("https://app.example.test/app", wave45Map),
		page("https://app.example.test/other", `<script type="importmap">{"imports":{"x":"./lib.js"}}</script>`),
	}
	if a, b := Analyze(in), Analyze([]models.Exchange{in[1], in[0]}); !reflect.DeepEqual(a, b) {
		t.Fatalf("order changed output:\n%+v\n%+v", a, b)
	}
	if Analyze(nil) == nil || len(Analyze(nil)) != 0 {
		t.Fatal("nil input must give empty non-nil")
	}
}
