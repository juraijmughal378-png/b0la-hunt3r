package eventhandler

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 35: proper HTML scanning (comments,
// inert content, duplicate attributes, entities, SVG
// nesting) and lexed sink detection (strings/comments
// inert, qualified/bracket/escape spellings count,
// case-sensitive, location target analysis).

func wave35Entries(body string) []Entry {
	return Analyze([]models.Exchange{
		page("https://app.example.test/home", body),
	})
}

func TestWave35InertShapesQuiet(t *testing.T) {
	bodies := []string{
		`<!-- <button onclick="eval(x)"> -->`,
		`<textarea><button onclick="eval(x)"></textarea>`,
		`<title><button onclick="eval(x)"></title>`,
		`<template><button onclick="eval(x)"></template>`,
		`<noscript><button onclick="eval(x)"></noscript>`,
		`<script>const s="<button onclick='eval(x)'>";</script>`,
		`<div title=" onclick=eval(x) "></div>`,
		`<div title="<button onclick='eval(x)'>"></div>`,
		`</div onclick="eval(x)">`,
		`<svg onload="eval(x)"><circle onclick="eval(x)"/></svg>`,
		`<svg><button onclick="eval(x)">y</button>`,
		`<svg><svg></svg><button onclick="eval(x)"></svg>`,
		`<plaintext><button onclick="eval(x)">`,
		`<?php <button onclick="eval(x)"> ?>`,
	}
	for _, body := range bodies {
		if got := wave35Entries(body); len(got) != 0 {
			t.Errorf("false positive %q: %+v", body, got)
		}
	}
	// A self-closing svg does not swallow what follows.
	got := wave35Entries(`<svg/><button onclick="save()">y</button>`)
	if len(got) != 1 || got[0].Verdict != VerdictInlineHandlers {
		t.Errorf("after self-closing svg: %+v", got)
	}
	// Duplicate attribute: first wins in browsers.
	got = wave35Entries(`<button onclick="save()" onclick="eval(x)">y</button>`)
	if len(got) != 1 || got[0].Verdict != VerdictInlineHandlers || got[0].Hits != 1 {
		t.Errorf("duplicate attr: %+v", got)
	}
}

func TestWave35DangerousSpellings(t *testing.T) {
	bodies := []string{
		"<button\tonclick=\"eval(x)\">y</button>",
		"<button\nonclick=\"eval(x)\">y</button>",
		`<button onclick="&#101;val(x)">y</button>`,
		`<button onclick="window.eval(x)">y</button>`,
		`<button onclick="globalThis['eval'](x)">y</button>`,
		`<button onclick="window['ev'+'al'](x)">y</button>`,
		`<button onclick="ev\u0061l(x)">y</button>`,
		`<button onclick="(eval)(x)">y</button>`,
		`<button onclick="(0,eval)(x)">y</button>`,
		`<button onclick="eval?.(x)">y</button>`,
		`<button onclick="window.document.write(x)">y</button>`,
		`<button onclick="document['wri'+'te'](x)">y</button>`,
		`<button onclick="location.href='/x'+secret">y</button>`,
		`<button onclick="location='javascript:alert(1)'">y</button>`,
		`<button onclick="location.href=' java\tscript:alert(1)'">y</button>`,
		`<button onclick="top.location=secret">y</button>`,
		`<button onclick="location.assign(secret)">y</button>`,
		`<button onclick="location.replace('data:text/html,x')">y</button>`,
		`<script onload="eval(x)"></script>`,
	}
	for _, body := range bodies {
		got := wave35Entries(body)
		if len(got) != 1 || got[0].Verdict != VerdictDangerousHandler || !got[0].Loud {
			t.Errorf("missed dangerous %q: %+v", body, got)
		}
	}
}

func TestWave35BenignHandlersQuiet(t *testing.T) {
	bodies := []string{
		`<button onclick="show('eval(x)')">y</button>`,
		"<button onclick=\"// eval(x)\">y</button>",
		`<button onclick="foo.eval(x)">y</button>`,
		`<button onclick="EVAL(x)">y</button>`,
		`<button onclick="DOCUMENT.WRITE(x)">y</button>`,
		`<button onclick="foo.document.write(x)">y</button>`,
		`<button onclick="location.href='/home'">y</button>`,
		`<button onclick="location.assign('/home')">y</button>`,
		`<button onclick="location.href += '#section'">y</button>`,
		`<button onclick="if (location.href === home) save()">y</button>`,
		`<button onclick="save(eval)">y</button>`,
		`<button onauxclick="save()">y</button>`,
	}
	for _, body := range bodies {
		got := wave35Entries(body)
		if len(got) != 1 || got[0].Verdict != VerdictInlineHandlers || got[0].Loud {
			t.Errorf("benign handler not quiet %q: %+v", body, got)
		}
	}
}

func TestWave35SecretAndAggregation(t *testing.T) {
	const secret = "s3cr3t-handler-xyz"
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice ", Method: " g et ", Status: 200,
			URL:          "https://app.example.test/items/123",
			ResponseBody: `<button onclick="eval('` + secret + `')">y</button>`},
		{IdentityLabel: "alice\nFAKE", Method: "GET", Status: 201,
			URL:          "https://app.example.test/items/456",
			ResponseBody: `<button onclick="eval(x)">y</button>`},
	})
	if len(got) != 1 || got[0].Hits != 2 || got[0].Method != "GET" ||
		got[0].Template != "/items/{id}" {
		t.Fatalf("aggregation = %+v", got)
	}
	if strings.Contains(got[0].Detail(), secret) ||
		strings.Contains(got[0].Detail(), "\nFAKE") {
		t.Errorf("detail leaks: %q", got[0].Detail())
	}
}

func TestWave35BoundariesDeterminism(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Errorf("nil: %+v", got)
	}
	for _, body := range []string{"", "<", "<button onclick", "\xff\xfe<><"} {
		_ = wave35Entries(body)
	}
	body := `<button onclick="eval(x)">y</button>`
	huge := strings.Repeat("a", maxBodyScan) + body
	if got := wave35Entries(huge); len(got) != 0 {
		t.Errorf("past bound flagged: %+v", got)
	}
	a := Analyze([]models.Exchange{
		page("https://app.example.test/b", body),
		page("https://app.example.test/a", body),
	})
	b := Analyze([]models.Exchange{
		page("https://app.example.test/a", body),
		page("https://app.example.test/b", body),
	})
	if len(a) != len(b) || a[0].Template != b[0].Template ||
		a[1].Template != b[1].Template {
		t.Errorf("reorder changed output: %+v vs %+v", a, b)
	}
}
