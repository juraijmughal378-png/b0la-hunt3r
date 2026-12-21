package webnnguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave18AVVerdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

// Wave 18 AV: an event-handler attribute is entity-decoded
// before it runs, so a shape whose every keyword letter is
// spelled as a numeric character reference must not slip
// past the keyword prefilter.
func TestWave18AVEntityEncodedHandler(t *testing.T) {
	body := `<button onclick="navigator.ml.create&#67;ontext()">x</button>`
	if got := wave18AVVerdicts(body, "https://app.example.test/x"); got[VerdictCreateContext] != 1 {
		t.Fatalf("entity-encoded handler: %v", got)
	}
	body = `<button onclick="new &#77;&#76;GraphBuilder(c)">x</button>`
	if got := wave18AVVerdicts(body, "https://app.example.test/x"); got[VerdictGraphBuilder] != 1 {
		t.Fatalf("entity-encoded builder: %v", got)
	}
}

// Wave 18 AV: characters whose Unicode lower-case form has a
// different byte length (Kelvin sign, dotted capital I) before
// a script must not shift the extractor's offsets.
func TestWave18AVUnicodeLowerOffsets(t *testing.T) {
	for _, prefix := range []string{"K", "İ"} {
		body := "<p>" + strings.Repeat(prefix, 32) + "</p>" +
			`<script>navigator.ml.createContext()</script>`
		if got := wave18AVVerdicts(body, "https://app.example.test/x"); got[VerdictCreateContext] != 1 {
			t.Errorf("prefix %q: %v", prefix, got)
		}
		body = "<p>" + strings.Repeat(prefix, 32) + "</p>" +
			`<template><script>navigator.ml.createContext()</script></template>` +
			`<script>new MLGraphBuilder(c)</script>`
		got := wave18AVVerdicts(body, "https://app.example.test/x")
		if got[VerdictCreateContext] != 0 || got[VerdictGraphBuilder] != 1 {
			t.Errorf("template prefix %q: %v", prefix, got)
		}
	}
}

// Wave 18 AV: blank identity labels aggregate to no identity
// at all, never an empty-string identity; Detail() itself
// strips line breakers from a hand-built entry.
func TestWave18AVBlankIdentityAndDetail(t *testing.T) {
	body := `<script>navigator.ml.createContext()</script>`
	got := Analyze([]models.Exchange{
		{IdentityLabel: "", Method: "GET", Status: 200,
			URL: "https://app.example.test/x", ResponseBody: body},
		{IdentityLabel: " \u2028 ", Method: "GET", Status: 200,
			URL: "https://app.example.test/x", ResponseBody: body},
		ex("https://app.example.test/x", body),
	})
	if len(got) != 1 || got[0].Hits != 3 ||
		len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" {
		t.Fatalf("blank identity aggregation: %+v", got)
	}
	e := Entry{Template: "/x\u2028FAKE", Method: "GET\nFAKE",
		Verdict: VerdictInsecureContext, Loud: true,
		Identities: []string{"alice\u2029FAKE"}, Hits: 1,
		Statuses: []int{200}, Shapes: []string{"ml.createContext\u0085FAKE"}}
	for _, bad := range []string{"\u2028", "\u2029", "\u0085", "\n"} {
		if strings.Contains(e.Detail(), bad) {
			t.Fatalf("manual entry breaker %q in detail %q", bad, e.Detail())
		}
	}
}

// Wave 18 AV: a recorded page URL a browser could not have
// loaded (non-http(s) scheme, out-of-range port) invents no
// insecure-context signal.
func TestWave18AVInvalidPageURLSkipped(t *testing.T) {
	body := `<script>navigator.ml.createContext()</script>`
	for _, u := range []string{
		"http://app.example.test:99999/x",
		"ws://app.example.test/x",
		"ftp://app.example.test/x",
	} {
		if got := Analyze([]models.Exchange{ex(u, body)}); len(got) != 0 {
			t.Errorf("invalid page %s: %+v", u, got)
		}
	}
	if got := wave18AVVerdicts(body, "http://app.example.test:8080/x"); got[VerdictInsecureContext] != 1 {
		t.Fatalf("valid http port page: %v", got)
	}
}

// Wave 18 AV: more local-binding spellings shadow the bare
// globals — a bare let/var declaration, an array
// destructuring, an import rename — while the qualified
// global still counts.
func TestWave18AVShadowSpellings(t *testing.T) {
	inert := []string{
		`<script>let navigator; navigator.ml.createContext()</script>`,
		`<script>var MLGraphBuilder; new MLGraphBuilder(c)</script>`,
		`<script>const [navigator] = arr; navigator.ml.createContext()</script>`,
		`<script>import {x as MLGraphBuilder} from "m"; new MLGraphBuilder(c)</script>`,
		`<script>let x = 1, navigator = fake; navigator.ml.createContext()</script>`,
	}
	for _, body := range inert {
		if got := wave18AVVerdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("shadowed %q: %v", body, got)
		}
	}
	live := `<script>let navigator; window.navigator.ml.createContext()</script>`
	if got := wave18AVVerdicts(live, "https://app.example.test/x"); got[VerdictCreateContext] != 1 {
		t.Fatalf("qualified global under shadow: %v", got)
	}
}
