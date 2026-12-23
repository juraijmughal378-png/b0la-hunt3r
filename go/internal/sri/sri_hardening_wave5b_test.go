package sri

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 5B (CSS url() review): a stylesheet or style
// attribute loads every url() it references — backgrounds,
// fonts, cursors, masks — not only its leading @imports.
// An https page whose CSS pulls an http image/font is mixed
// content exactly like an http <img>, and was invisible.
func TestWave5BCSSURLMixedPassive(t *testing.T) {
	for _, body := range []string{
		`<div style="background-image:url(http://img.example.net/p.png)"></div>`,
		`<div style="background: URL( 'http://img.example.net/p.png' )"></div>`,
		`<style>.x{background:url(http://img.example.net/p.png)}</style>`,
		`<style>@font-face{font-family:x;src:url(http://cdn.example.net/f.woff2)}</style>`,
		`<style>.x{cursor:url(http://img.example.net/c.cur),auto}</style>`,
		`<span style="background-image:image-set(url(http://img.example.net/p.png) 1x)"></span>`,
		`<div style="background:url(\68ttp://img.example.net/p.png)"></div>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		by := verdicts(entries)
		e, ok := by[VerdictMixedPassive]
		if !ok || e.Loud || len(e.Hosts) == 0 {
			t.Errorf("%s: entries = %+v, want quiet mixed-passive", body, entries)
		}
	}
}

func TestWave5BCSSURLInertShapesStayQuiet(t *testing.T) {
	for _, body := range []string{
		// Comments and string literals load nothing.
		`<style>/* url(http://img.example.net/p.png) */ .x{color:red}</style>`,
		`<style>.x{content:"url(http://img.example.net/p.png)"}</style>`,
		`<div style="--hero:url(http://img.example.net/p.png)"></div>`,
		`<style>.x{--hero:url(http://img.example.net/p.png)}</style>`,
		// data: and same-origin https references are not mixed.
		`<div style="background:url(data:image/png;base64,iVBORw0KGgo=)"></div>`,
		`<div style="background:url(https://img.example.net/p.png)"></div>`,
		`<div style="background:url(/static/p.png)"></div>`,
		// A style attribute on inert elements loads nothing.
		`<template style="background:url(http://img.example.net/p.png)"></template>`,
		`<noscript style="background:url(http://img.example.net/p.png)"></noscript>`,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Errorf("%s: entries = %+v, want none", body, entries)
		}
	}

	// @import keeps its existing style judgement and is not
	// double-counted as a passive url() load.
	entries := Analyze([]models.Exchange{page(
		`<style>@import url(http://cdn.example.net/a.css);</style>`)})
	by := verdicts(entries)
	if _, ok := by[VerdictMixedActive]; !ok {
		t.Fatalf("@import entries = %+v, want mixed-active", entries)
	}
	if _, ok := by[VerdictMixedPassive]; ok {
		t.Fatalf("@import entries = %+v, want no passive double-count", entries)
	}
}
