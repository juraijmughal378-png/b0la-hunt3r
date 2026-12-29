package fontguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 (lane U): inert style contexts,
// percent-encoded and punycode hosts, and CORS hints
// that do not match the font fetch.

const review29Font = `<style>@font-face{font-family:X;` +
	`src:url(https://fonts.example.test/f.woff2);font-display:swap}</style>`

func review29Entries(body string) []Entry {
	return Analyze([]models.Exchange{
		page("https://app.example.test/app", body),
	})
}

func TestReview20261229InertStyleContexts(t *testing.T) {
	// A <style> spelling inside script text, RCDATA,
	// template or noscript content is not a stylesheet,
	// and a style element whose type is not CSS is never
	// applied; none may raise the loud http verdict.
	httpFace := `@font-face{font-family:X;` +
		`src:url(http://cdn.example.test/f.woff2);font-display:swap}`
	for _, body := range []string{
		`<script>var s="<style>` + httpFace + `</style>";</script>`,
		`<textarea><style>` + httpFace + `</style></textarea>`,
		`<title><style>` + httpFace + `</style></title>`,
		`<template><style>` + httpFace + `</style></template>`,
		`<noscript><style>` + httpFace + `</style></noscript>`,
		`<style type="text/plain">` + httpFace + `</style>`,
	} {
		if got := review29Entries(body); len(got) != 0 {
			t.Errorf("inert style flagged %q: %+v", body, got)
		}
	}
	// Positive controls: a real style element, with an
	// explicit CSS type, still flags loud; a real style
	// after inert content is still seen.
	for _, body := range []string{
		`<style>` + httpFace + `</style>`,
		`<style type="text/css">` + httpFace + `</style>`,
		`<script>var s="x";</script><style>` + httpFace + `</style>`,
		`<template><p>x</p></template><style>` + httpFace + `</style>`,
		`<!--><style>` + httpFace + `</style>`,
	} {
		got := review29Entries(body)
		if e := verdicts(got)[VerdictHTTPFont]; e.Hits != 1 || !e.Loud {
			t.Errorf("real style missed %q: %+v", body, got)
		}
	}
}

func TestReview20261229PercentAndPunycodeHosts(t *testing.T) {
	// Browsers percent-decode the host before resolving
	// it: an http font spelled with an escaped host
	// letter is still plain http on an https page, not
	// a malformed src.
	got := review29Entries(`<style>@font-face{font-family:X;` +
		`src:url(http://%63dn.example.test/f.woff2);font-display:swap}</style>`)
	if e := verdicts(got)[VerdictHTTPFont]; e.Hits != 1 || !e.Loud {
		t.Errorf("percent-host http font not loud: %+v", got)
	}
	// A percent-encoded page host is still a page: its
	// same-origin font inventories instead of the whole
	// exchange being dropped.
	got = Analyze([]models.Exchange{
		page("https://%61pp.example.test/app",
			`<style>@font-face{font-family:X;src:url(/f.woff2);font-display:swap}</style>`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictSameOriginFont {
		t.Errorf("percent-host page dropped: %+v", got)
	}
	// The punycode and unicode spellings of one host are
	// one origin for the font relation, not cross-origin.
	got = Analyze([]models.Exchange{
		page("https://münchen.example.test/app",
			`<style>@font-face{font-family:X;`+
				`src:url(https://xn--mnchen-3ya.example.test/f.woff2);font-display:swap}</style>`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictSameOriginFont {
		t.Errorf("punycode spelling judged cross-origin: %+v", got)
	}
	// Positive control: a genuinely different host stays
	// cross-origin.
	got = review29Entries(review29Font)
	if len(got) != 1 || got[0].Verdict != VerdictCrossOriginNoCORSHint {
		t.Errorf("cross-origin control: %+v", got)
	}
}

func TestReview20261229CORSHintMustMatchFetch(t *testing.T) {
	// A preconnect warms one origin in one credentials
	// mode: an http hint does not cover an https font, a
	// use-credentials hint does not cover the anonymous
	// font fetch, and a hint inside script text or a
	// template is not a link at all.
	for _, hint := range []string{
		`<link rel="preconnect" href="http://fonts.example.test" crossorigin>`,
		`<link rel="preconnect" href="https://fonts.example.test" crossorigin="use-credentials">`,
		`<script>var s='<link rel="preconnect" href="https://fonts.example.test" crossorigin>';</script>`,
		`<template><link rel="preconnect" href="https://fonts.example.test" crossorigin></template>`,
	} {
		got := review29Entries(hint + review29Font)
		if len(got) != 1 || got[0].Verdict != VerdictCrossOriginNoCORSHint {
			t.Errorf("non-matching hint %q counted: %+v", hint, got)
		}
	}
	// Positive controls: anonymous (bare or named) https
	// hints still cover the font.
	for _, hint := range []string{
		`<link rel="preconnect" href="https://fonts.example.test" crossorigin>`,
		`<link rel="preconnect" href="https://fonts.example.test" crossorigin="anonymous">`,
	} {
		got := review29Entries(hint + review29Font)
		if len(got) != 1 || got[0].Verdict != VerdictCrossOriginFont {
			t.Errorf("matching hint %q not counted: %+v", hint, got)
		}
	}
}
