package domsink

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave45 DB (reviewer second pass): a private name is a
// class member, never the global eval/Function.
func TestWave45PrivateNamesInert(t *testing.T) {
	for _, body := range []string{
		`<script>class A{#eval(x){} m(){this.#eval(y)}}</script>`,
		`<script>class A{#Function(x){} m(){this.#Function(y)}}</script>`,
		`<script>class A{#setTimeout(x){} m(){this.#setTimeout("tick()")}}</script>`,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Fatalf("body %q entries = %+v, want none", body, entries)
		}
	}
	// The real globals still fire.
	entries := Analyze([]models.Exchange{
		page(`<script>class A{#m(){eval(x)}}</script>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictEvalFamily {
		t.Fatalf("entries = %+v", entries)
	}
}

// Wave45 DB: srcdoc assignment and createContextualFragment
// are HTML sinks; a parenthesised string timer still runs
// as code; location.pathname and msg/evt.data are sources.
func TestWave45NewSinksAndSources(t *testing.T) {
	for _, body := range []string{
		`<script>iframe.srcdoc = location.hash;</script>`,
		`<script>var f = range.createContextualFragment(location.search);</script>`,
		`<script>el.innerHTML = location.pathname;</script>`,
		`<script>addEventListener("message", msg => { el.innerHTML = msg.data; });</script>`,
		`<script>addEventListener("message", evt => { el.innerHTML = evt.data; });</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictSourceAndSink {
			t.Fatalf("body %q entries = %+v", body, entries)
		}
	}
	// Sink-only shapes stay quiet inventory.
	for _, body := range []string{
		`<script>iframe.srcdoc = "<p>hi</p>";</script>`,
		`<script>el.innerHTML = foo.msg.data;</script>`,
	} {
		for _, e := range Analyze([]models.Exchange{page(body)}) {
			if e.Loud {
				t.Fatalf("body %q loud entry = %+v", body, e)
			}
		}
	}
	entries := Analyze([]models.Exchange{
		page(`<script>setTimeout(("tick()"), 10);</script>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictEvalFamily {
		t.Fatalf("parenthesised timer entries = %+v", entries)
	}
}

// Wave45 DB: a regex starting the statement after a
// control head, or as the for-of iterable, is inert;
// division in the same positions must not swallow a sink.
func TestWave45RegexAfterControlHead(t *testing.T) {
	for _, body := range []string{
		`<script>if (x) /eval(y)/.test(z);</script>`,
		`<script>while (x) /eval(y)/.test(z);</script>`,
		`<script>for (x of /eval(y)/.source) {}</script>`,
		`<script>for (const x of /eval(y)/.source) {}</script>`,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Fatalf("body %q entries = %+v, want none", body, entries)
		}
	}
	for _, body := range []string{
		`<script>if (x) y / 2; eval(z);</script>`,
		`<script>if (x) (y) / 2; eval(z);</script>`,
		`<script>foo.if(x) / 2; eval(z);</script>`,
		`<script>for (x of y) eval(z);</script>`,
		`<script>var q = (a + b) / 2; eval(z);</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictEvalFamily {
			t.Fatalf("body %q entries = %+v", body, entries)
		}
	}
}

// Wave45 DB: the template/script elements' own handlers
// are live; template content and inert attributes are not.
func TestWave45ElementOwnHandlers(t *testing.T) {
	for _, body := range []string{
		`<template onclick="eval(x)"></template>`,
		`<script onclick="eval(x)">var a = 1;</script>`,
	} {
		found := false
		for _, e := range Analyze([]models.Exchange{page(body)}) {
			found = found || e.Loud
		}
		if !found {
			t.Fatalf("body %q: want loud entry", body)
		}
	}
	for _, body := range []string{
		`<template><div onclick="eval(x)"></div></template>`,
		`<template href="javascript:evil()"></template>`,
		`<template srcdoc="<script>eval(x)</script>"></template>`,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Fatalf("body %q entries = %+v, want none", body, entries)
		}
	}
}

// Wave45 DB: deeply nested templates and huge identifier
// runs lex in bounded time (both were quadratic).
func TestWave45LexingBounds(t *testing.T) {
	nested := "<script>var s=" + strings.Repeat("`${", 5000) +
		"x" + strings.Repeat("}`", 5000) + ";</script>"
	start := time.Now()
	if entries := Analyze([]models.Exchange{page(nested)}); len(entries) != 0 {
		t.Fatalf("nested entries = %+v", entries)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("nested template lexing took %s", elapsed)
	}
	// A sink in a shallow interpolation is still seen.
	entries := Analyze([]models.Exchange{
		page("<script>var s=`${eval(x)}`;</script>")})
	if len(entries) != 1 || entries[0].Verdict != VerdictEvalFamily {
		t.Fatalf("interpolated eval entries = %+v", entries)
	}
	start = time.Now()
	entries = Analyze([]models.Exchange{
		page(strings.Repeat("a", 200*1024) + ";eval(x);")})
	if len(entries) != 1 || entries[0].Verdict != VerdictEvalFamily {
		t.Fatalf("huge identifier entries = %+v", entries)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("huge identifier lexing took %s", elapsed)
	}
}
