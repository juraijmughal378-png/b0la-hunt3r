package styleguard

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 42 (reviewer second pass): foreign
// content in the HTML scanner (mirroring svgguard),
// script double-escape, template contents that quote
// their own close tag, @import position, @namespace
// URIs and bad-url tokens. Each shape below was
// confirmed against the pre-fix scanner first.

const wave42Import = `@import "http://cdn.example.test/x.css";`

// Script data double-escape and template contents that
// quote </template> in script/comment text stay inert;
// a template spelled in script text does not nest.
func TestWave42ScriptEscapeAndTemplateQuoting(t *testing.T) {
	for name, body := range map[string]string{
		"double escape": `<script><!--<script></script><style>` +
			wave42Import + `</style>--></script>`,
		"template script close": `<template><script>` +
			`var s = "</template>";</script><style>` +
			wave42Import + `</style></template>`,
		"template comment close": `<template><!-- </template> -->` +
			`<style>` + wave42Import + `</style></template>`,
		"template style close": `<template><style>` +
			`a { content: "</template>"; }</style><style>` +
			wave42Import + `</style></template>`,
		"cdata in svg in template": `<template><svg>` +
			`<![CDATA[> </template> <style>` + wave42Import +
			`</style> ]]></svg></template>`,
	} {
		if entries := wave12Entries("https://app.example.test/home", "", body); len(entries) != 0 {
			t.Errorf("%s: entries = %+v, want none", name, entries)
		}
	}
	entries := wave12Entries("https://app.example.test/home", "",
		`<template><script>var s = "<template>";</script></template>`+
			`<style>`+wave42Import+`</style>`)
	if !wave12Has(entries, VerdictHTTPImport) {
		t.Fatalf("after template entries = %+v, want http import", entries)
	}
}

// In pure foreign content the raw-text names are
// ordinary elements, template/plaintext are live, CDATA
// is character data and self-closing slashes are
// acknowledged. At integration points HTML rules apply.
func TestWave42ForeignContent(t *testing.T) {
	live := map[string]string{
		"textarea style": `<svg><textarea><style>` + wave42Import +
			`</style></textarea></svg>`,
		"title style": `<svg><title><style>` + wave42Import +
			`</style></title></svg>`,
		"template style": `<svg><template><style>` + wave42Import +
			`</style></template></svg>`,
		"plaintext style": `<svg><plaintext><style>` + wave42Import +
			`</style></svg>`,
		"script self-closing": `<svg><script/><style>` + wave42Import +
			`</style></svg>`,
		"inline in textarea": `<svg><textarea>` +
			`<circle style="background:url(http://cdn.example.test/x.png)"/>` +
			`</textarea></svg>`,
		"breakout cdata": `<svg><div><![CDATA[> <style>` +
			wave42Import + `</style> ]]></div></svg>`,
	}
	for name, body := range live {
		entries := wave12Entries("https://app.example.test/home", "", body)
		if len(entries) == 0 {
			t.Errorf("%s: entries = %+v, want a verdict", name, entries)
		}
	}
	for name, body := range map[string]string{
		"foreign cdata": `<svg><![CDATA[> <style>` + wave42Import +
			`</style> ]]></svg>`,
		"desc title style": `<svg><desc><title><style>` +
			wave42Import + `</style></title></desc></svg>`,
		"foreignObject template": `<svg><foreignObject><template>` +
			`<style>` + wave42Import +
			`</style></template></foreignObject></svg>`,
	} {
		if entries := wave12Entries("https://app.example.test/home", "", body); len(entries) != 0 {
			t.Errorf("%s: entries = %+v, want none", name, entries)
		}
	}
	// A self-closing foreign style swallows nothing.
	entries := wave12Entries("https://app.example.test/home", "",
		`<svg><style/><div style="background:`+
			`url(http://cdn.example.test/x.png)"></div></svg>`)
	if !wave12Has(entries, VerdictHTTPURLInHTTPS) {
		t.Fatalf("style self-closing entries = %+v", entries)
	}
}

// A foreign style element's sheet is its child text:
// CDATA literal, entities decoded, descendant element
// text excluded, nested style counted once as its own.
func TestWave42ForeignStyleText(t *testing.T) {
	entries := wave12Entries("https://app.example.test/home", "",
		`<svg><style><![CDATA[`+wave42Import+`]]></style></svg>`)
	if !wave12Has(entries, VerdictHTTPImport) {
		t.Fatalf("cdata style entries = %+v", entries)
	}
	entries = wave12Entries("https://app.example.test/home", "",
		`<svg><style>@import &quot;http://cdn.example.test/x.css&quot;;`+
			`</style></svg>`)
	if !wave12Has(entries, VerdictHTTPImport) {
		t.Fatalf("entity style entries = %+v", entries)
	}
	entries = wave12Entries("https://app.example.test/home", "",
		`<svg><style><circle>`+wave42Import+`</circle></style></svg>`)
	if len(entries) != 0 {
		t.Fatalf("descendant text entries = %+v, want none", entries)
	}
	entries = wave12Entries("https://app.example.test/home", "",
		`<svg><style>@import "/a.css";<style>`+wave42Import+
			`</style></style></svg>`)
	by := verdicts(entries)
	if by[VerdictHTTPImport].Hits != 1 ||
		by[VerdictSameOriginImport].Hits != 1 {
		t.Fatalf("nested style entries = %+v, want one of each", entries)
	}
}

// An @import must precede all other rules except
// @charset and empty @layer statements, and cannot
// nest. Late/nested imports are dropped, never fetched.
func TestWave42ImportPosition(t *testing.T) {
	for name, css := range map[string]string{
		"after rule":      `a { color: red; } ` + wave42Import,
		"in media":        `@media screen { ` + wave42Import + ` }`,
		"in supports":     `@supports (display: grid) { ` + wave42Import + ` }`,
		"after layer blk": `@layer a { } ` + wave42Import,
		"after font-face": `@font-face { font-family: x; } ` + wave42Import,
		"after namespace": `@namespace svg url(http://www.w3.org/2000/svg); ` + wave42Import,
		"ident before":    `x ` + wave42Import,
		"second late":     wave42Import + ` a { color: red; } @import "http://cdn.example.test/y.css";`,
	} {
		entries := wave12Entries("https://app.example.test/home", "",
			`<style>`+css+`</style>`)
		want := 0
		if name == "second late" {
			want = 1
		}
		if e := verdicts(entries)[VerdictHTTPImport]; e.Hits != want {
			t.Errorf("%s: entries = %+v, want %d http import hit(s)",
				name, entries, want)
		}
	}
	for name, css := range map[string]string{
		"first":         wave42Import,
		"after charset": `@charset "UTF-8"; ` + wave42Import,
		"after layer":   `@layer a, b; ` + wave42Import,
		"between layers": `@layer a; ` + wave42Import +
			` @layer b; @import "http://cdn.example.test/y.css";`,
		"cdo cdc":        `<!-- ` + wave42Import + ` -->`,
		"comment":        `/* note */ ` + wave42Import,
		"unknown atrule": `@unknown-thing foo; ` + wave42Import,
		"two imports": wave42Import +
			` @import "http://cdn.example.test/y.css";`,
	} {
		entries := wave12Entries("https://app.example.test/home", "",
			`<style>`+css+`</style>`)
		if !wave12Has(entries, VerdictHTTPImport) {
			t.Errorf("%s: entries = %+v, want http import", name, entries)
		}
	}
	// Served CSS follows the same position rule.
	entries := wave12Entries("https://app.example.test/x.css", "",
		`a { color: red; } `+wave42Import)
	if len(entries) != 0 {
		t.Fatalf("served late import entries = %+v, want none", entries)
	}
}

// An @namespace URI is never fetched, and an unquoted
// url() with internal whitespace or a parenthesis is a
// bad-url token. The legacy javascript: spelling with
// parentheses stays loud.
func TestWave42NamespaceAndBadURL(t *testing.T) {
	for name, body := range map[string]string{
		"namespace url": `<style>@namespace svg ` +
			`url(http://www.w3.org/2000/svg); a { color: red; }</style>`,
		"bad url space": `<style>a { background: ` +
			`url(http://cdn.example.test/x y.png); }</style>`,
		"bad url paren": `<style>a { background: ` +
			`url(http://cdn.example.test/a(b).png); }</style>`,
	} {
		if entries := wave12Entries("https://app.example.test/home", "", body); len(entries) != 0 {
			t.Errorf("%s: entries = %+v, want none", name, entries)
		}
	}
	entries := wave12Entries("https://app.example.test/home", "",
		`<style>a { background: url(javascript:alert(1)); }</style>`)
	if !wave12Has(entries, VerdictDangerousCSS) {
		t.Fatalf("javascript url entries = %+v, want dangerous", entries)
	}
	entries = wave12Entries("https://app.example.test/home", "",
		`<style>a { background: url(http://cdn.example.test/x.png); }</style>`)
	if !wave12Has(entries, VerdictHTTPURLInHTTPS) {
		t.Fatalf("plain url entries = %+v, want http url", entries)
	}
}

// Many comments, deep template/foreign nesting and
// nested foreign styles stay bounded and deterministic.
func TestWave42BoundedDeterministic(t *testing.T) {
	body := strings.Repeat("<!--x-->", 10000) +
		strings.Repeat("<template><svg>", 1000) +
		strings.Repeat("</svg></template>", 1000) +
		`<svg>` + strings.Repeat("<style>", 1000) +
		wave42Import +
		strings.Repeat("</style>", 1000) + `</svg>`
	start := time.Now()
	entries := wave12Entries("https://app.example.test/home", "", body)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("huge body took %v (quadratic scan?)", elapsed)
	}
	if e := verdicts(entries)[VerdictHTTPImport]; e.Hits != 1 {
		t.Fatalf("huge entries = %+v, want one http import", entries)
	}
	exchanges := []models.Exchange{
		page("https://app.example.test/b",
			`<svg><template><style>`+wave42Import+`</style></template></svg>`),
		page("https://app.example.test/a",
			`<style>a { color: red; } `+wave42Import+`</style>`),
	}
	if first, second := Analyze(exchanges), Analyze(exchanges); !reflect.DeepEqual(first, second) {
		t.Fatalf("non-deterministic:\n%+v\n%+v", first, second)
	}
}
