package domsink

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 12 (2026-12-16).

func TestHardeningInertCodeShapes(t *testing.T) {
	for name, body := range map[string]string{
		"comment":       `<script>// eval(x); el.innerHTML = location.hash;</script>`,
		"block comment": `<script>/* eval(x) */ var a = 1;</script>`,
		"string":        `<script>var s = "eval(x); el.innerHTML = location.hash";</script>`,
		"regex":         `<script>var r = /eval\(|innerHTML =/;</script>`,
		"prose":         `<html><body>Never call eval(x) or set el.innerHTML = location.hash</body></html>`,
		"textarea":      `<textarea><script>eval(x)</script></textarea>`,
		"template":      `<template><script>eval(x)</script></template>`,
		"non-js type":   `<script type="text/plain">eval(x)</script>`,
		"comparison":    `<script>if (el.innerHTML == location.hash) {}</script>`,
		"strict cmp":    `<script>if (el.innerHTML === x) {}</script>`,
		"method eval":   `<script>foo.eval(x); foo.setTimeout("x()", 1);</script>`,
		"method doc":    `<script>foo.document.write(location.hash);</script>`,
		"data-href":     `<a data-href="javascript:evil()">x</a>`,
		"commented uri": `<!-- <a href="javascript:evil()">x</a> -->`,
		"title uri":     `<div title="href='javascript:evil()'"></div>`,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Fatalf("%s flagged: %+v", name, entries)
		}
	}
}

func TestHardeningExecutedCodeShapes(t *testing.T) {
	for name, body := range map[string]string{
		"bracket sink":    `<script>el["innerHTML"] = location.hash;</script>`,
		"escaped ident":   `<script>el.innerHTML = location.h\u0061sh;</script>`,
		"escaped eval":    `<script>\u0065val(x);</script>`,
		"window eval":     `<script>window.eval(x);</script>`,
		"indirect eval":   `<script>(0, eval)(x);</script>`,
		"Function call":   `<script>var f = Function("return 1");</script>`,
		"template interp": "<script>el.innerHTML = `${location.hash}`;</script>",
		"handler":         `<button onclick="el.innerHTML = location.hash">x</button>`,
		"href source":     `<script>el.innerHTML = location.href;</script>`,
		"concat timer":    `<script>setTimeout("tick" + "()", 1);</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		loud := false
		for _, e := range entries {
			loud = loud || e.Loud
		}
		if !loud {
			t.Fatalf("%s missed/not loud: %+v", name, entries)
		}
	}
	// A string timer is eval-family; a function timer is not.
	if e := Analyze([]models.Exchange{page(`<script>setTimeout(tick, 1);</script>`)}); len(e) != 0 {
		t.Fatalf("function timer flagged: %+v", e)
	}
}

func TestHardeningJavaScriptURIShapes(t *testing.T) {
	for name, body := range map[string]string{
		"unquoted":    `<a href=javascript:evil()>x</a>`,
		"entity":      `<a href="&#106;avascript:evil()">x</a>`,
		"tab split":   "<a href=\"java\tscript:evil()\">x</a>",
		"formaction":  `<button formaction="javascript:evil()">x</button>`,
		"leading ctl": "<a href=\"\x01 javascript:evil()\">x</a>",
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictJavaScriptURI {
			t.Fatalf("%s missed: %+v", name, entries)
		}
	}
	// NBSP is not stripped by URL parsing: not a scheme.
	if e := Analyze([]models.Exchange{page("<a href=\"\u00a0javascript:evil()\">x</a>")}); len(e) != 0 {
		t.Fatalf("NBSP javascript uri flagged: %+v", e)
	}
}

func TestHardeningHugeBody(t *testing.T) {
	body := `<script>` + strings.Repeat("var a=1;", 40000) + `eval(x);</script>`
	_ = Analyze([]models.Exchange{page(body)}) // bounded scan, no crash
	body = `<script>eval(x);` + strings.Repeat(" ", maxBodyScan) + `</script>`
	if e := Analyze([]models.Exchange{page(body)}); len(e) != 1 {
		t.Fatalf("early eval in huge body missed: %+v", e)
	}
}
