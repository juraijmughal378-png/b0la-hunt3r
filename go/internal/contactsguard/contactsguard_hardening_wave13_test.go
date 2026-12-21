package contactsguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave13 (extra): contacts lex brought to the clipboardguard
// generation — repeated global qualifiers, bracket-concat and
// optional-bracket spellings, javascript:/srcdoc executable
// surfaces, inert containers and lookalike handlers, plus
// unicode label/method/template folding and a prefilter that
// runs on the decoded snippet.

func w13Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w13HTTPS = "https://app.example.test/x"
const w13Call = "navigator.contacts.select(['email'])"

func TestWave13QualifiedConcatBracketShapes(t *testing.T) {
	for _, code := range []string{
		"window.window.navigator.contacts.select([])",
		"globalThis.window.navigator.contacts.select([])",
		"self.self.navigator.contacts.getProperties()",
		"navigator['con'+'tacts'].select([])",
		"navigator.contacts['sel'+'ect']([])",
		"navigator.contacts?.['select']([])",
		"navigator?.['contacts'].select([])",
		"window['navig'+'ator']['con'+'tacts']['sel'+'ect']([])",
		"'con'+'tacts' in window.window.navigator",
		"'select' in window.window.navigator.contacts",
	} {
		want := VerdictSelect
		if strings.Contains(code, "getProperties") {
			want = VerdictProperties
		}
		if got := w13Verdicts("<script>"+code+"</script>", w13HTTPS); got[want] != 1 || len(got) != 1 {
			t.Errorf("shape %q: %v, want one %s", code, got, want)
		}
	}
	// Lookalikes stay inert under the wider qualifier.
	for _, code := range []string{
		"foo.window.navigator.contacts.select([])",
		"window.foo.navigator.contacts.select([])",
		"navigator['con'+'tact'].select([])",
		"navigator.contacts['sel'+'ect2']([])",
	} {
		if got := w13Verdicts("<script>"+code+"</script>", w13HTTPS); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", code, got)
		}
	}
}

func TestWave13ExecutableSurfaces(t *testing.T) {
	live := []string{
		`<a href="javascript:` + w13Call + `">x</a>`,
		`<form action="javascript:` + w13Call + `"></form>`,
		// Entity-encoded handler: decoded snippet must be
		// scanned even though the raw body carries neither
		// needle spelling.
		`<button onclick="&#110;avigator.&#99;ontacts.select([])">x</button>`,
		`<iframe srcdoc="<script>` + w13Call + `</script>"></iframe>`,
		// Handler on a script element runs even when its
		// inline body is ignored (src present): exactly once.
		`<script src="x.js" onclick="` + w13Call + `">` + w13Call + `</script>`,
	}
	for _, body := range live {
		if got := w13Verdicts(body, w13HTTPS); got[VerdictSelect] != 1 || len(got) != 1 {
			t.Errorf("live surface %q: %v", body, got)
		}
	}
	inert := []string{
		"<textarea><script>" + w13Call + "</script></textarea>",
		"<template><script>" + w13Call + "</script></template>",
		"<noscript><script>" + w13Call + "</script></noscript>",
		"<plaintext><script>" + w13Call + "</script>",
		`<button onbanana="` + w13Call + `">x</button>`,
		`<iframe sandbox srcdoc="<script>` + w13Call + `</script>"></iframe>`,
		`<div href="javascript:` + w13Call + `">x</div>`,
	}
	for _, body := range inert {
		if got := w13Verdicts(body, w13HTTPS); len(got) != 0 {
			t.Errorf("inert surface flagged %q: %v", body, got)
		}
	}
}

func TestWave13UnicodeFoldingAggregation(t *testing.T) {
	body := "<script>" + w13Call + "</script>"
	got := Analyze([]models.Exchange{
		{IdentityLabel: "a\u00a0b\u200b", Method: "G\u00a0ET\u200b", Status: 200,
			URL: "https://app.example.test/x\u200b/y", ResponseBody: body},
		{IdentityLabel: "a b", Method: "GET", Status: 201,
			URL: "https://app.example.test/x/y", ResponseBody: body},
	})
	if len(got) != 1 || got[0].Hits != 2 || got[0].Method != "GET" ||
		got[0].Template != "/x/y" || len(got[0].Identities) != 1 ||
		got[0].Identities[0] != "a b" ||
		strings.ContainsAny(got[0].Detail(), "\u200b\u00a0") {
		t.Errorf("unicode folding: %+v", got)
	}
}
