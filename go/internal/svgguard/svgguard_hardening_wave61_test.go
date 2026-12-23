package svgguard

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 61: inert contexts, real spellings,
// lookalikes, aggregation/secrets and bounded scanning.
// Each shape below was confirmed against the pre-fix
// scanner first (false loud, false quiet or worse).

func wave61Entries(url, ct, body string) []Entry {
	ex := page(url, body)
	if ct != "" {
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: "Content-Type", Present: true, Value: ct},
		}
	}
	return Analyze([]models.Exchange{ex})
}

func wave61NoLoud(t *testing.T, name string, entries []Entry) {
	t.Helper()
	for _, e := range entries {
		if e.Loud {
			t.Errorf("%s: entries = %+v, want no loud", name, entries)
		}
	}
}

// SVG markup quoted in template (nested), noscript, xmp,
// plaintext, iframe, script/style/textarea/title content,
// quoted attribute values, bogus comments and JSON bodies
// is inert; a self-closing slash does not close an HTML
// raw-text or template element.
func TestWave61InertContextsQuiet(t *testing.T) {
	loud := `<svg onload="x()"><script>x()</script></svg>`
	for name, body := range map[string]string{
		"template":        `<template>` + loud + `</template>`,
		"template nested": `<template><template></template>` + loud + `</template>`,
		"noscript":        `<noscript>` + loud + `</noscript>`,
		"xmp":             `<xmp>` + loud + `</xmp>`,
		"plaintext":       `<plaintext>` + loud,
		"iframe":          `<iframe>` + loud + `</iframe>`,
		"script string":   `<script>var s = "` + loud + `";</script>`,
		"style":           `<style>/* ` + loud + ` */</style>`,
		"textarea":        `<textarea>` + loud + `</textarea>`,
		"title":           `<title>` + loud + `</title>`,
		"quoted attr":     `<div title="` + loud + `"></div>`,
		"bogus close":     `</ ` + loud + ` >`,
		"script slash":    `<script/>` + loud,
		"style slash":     `<style/>` + loud,
		"template slash":  `<template/>` + loud,
		// Script-data double escape: the inner </script>
		// does not close the outer element.
		"double escape": `<script><!--<script></script>` + loud +
			`--></script>`,
		// A </template> spelled in template script content
		// does not close the template.
		"template script": `<template><script></template></script>` +
			loud + `</template>`,
	} {
		entries := wave61Entries("https://app.example.test/page", "", body)
		if len(entries) != 0 {
			t.Errorf("%s: entries = %+v, want none", name, entries)
		}
	}
	// Inert first, real after: the real block still counts.
	entries := wave61Entries("https://app.example.test/page", "",
		`<template>`+loud+`</template><svg><circle r="1"/></svg>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictCleanSVG {
		t.Fatalf("after template entries = %+v, want one clean", entries)
	}
	// Template content inside a foreignObject (HTML
	// content) is inert, while the surrounding shapes
	// count. A template in pure SVG content is an
	// ordinary foreign element with live children
	// (wave 42 supersedes the original template-in-svg
	// pin here).
	entries = wave61Entries("https://app.example.test/page", "",
		`<svg><template><circle onload="x()"/></template>`+
			`<circle onclick="y()"/></svg>`)
	if e := verdicts(entries)[VerdictEventHandler]; e.Hits != 2 {
		t.Fatalf("template-in-svg entries = %+v, want 2 handler hits", entries)
	}
	entries = wave61Entries("https://app.example.test/page", "",
		`<svg><foreignObject><template>`+loud+
			`</template></foreignObject></svg>`)
	wave61NoLoud(t, "template in foreignObject", entries)
	// A JSON body quoting markup is data, not a document.
	for _, ct := range []string{"application/json",
		"application/ld+json; charset=utf-8"} {
		entries = wave61Entries("https://app.example.test/api", ct,
			`{"x":"<svg onload='x()'></svg>"}`)
		if len(entries) != 0 {
			t.Errorf("json %s: entries = %+v, want none", ct, entries)
		}
	}
}

// Real spellings count: entity/tab/newline-obfuscated
// javascript: targets, unquoted and single-quoted
// attributes, first-duplicate-wins, uppercase HTML names,
// animate/set href retargeting, foreignObject handlers,
// xlink:href, known handlers beyond the old short list,
// and live markup after abrupt/incorrect comment closes.
func TestWave61RealSpellingsLoud(t *testing.T) {
	for name, body := range map[string]string{
		"entity href":    `<svg><a href="&#106;avascript:x()">y</a></svg>`,
		"tab in scheme":  "<svg><a href=\"java\tscript:x()\">y</a></svg>",
		"newline scheme": "<svg><a href=\"java\nscript:x()\">y</a></svg>",
		"unquoted":       `<svg><a href=javascript:x()>y</a></svg>`,
		"single quoted":  `<svg><a href='javascript:x()'>y</a></svg>`,
		"dup first wins": `<svg><a href="javascript:x()" href="https://app.example.test/">y</a></svg>`,
		"uppercase":      `<SVG><A HREF="javascript:x()">y</A></SVG>`,
		"xlink":          `<svg><a xlink:href="javascript:x()">y</a></svg>`,
		"animate values": `<svg><a href="https://app.example.test/"><animate attributeName="href" values="https://app.example.test/;javascript:x()"/></a></svg>`,
		"set xlink":      `<svg><a><set attributeName="xlink:href" to="javascript:x()"/></a></svg>`,
	} {
		entries := wave61Entries("https://app.example.test/page", "", body)
		if _, ok := verdicts(entries)[VerdictJavaScriptHref]; !ok {
			t.Errorf("%s: entries = %+v, want javascript href", name, entries)
		}
	}
	entries := wave61Entries("https://app.example.test/page", "",
		`<svg><a><animate attributeName="href" values="javascript:x()"/></a></svg>`)
	if e := verdicts(entries)[VerdictJavaScriptHref]; len(e.Shapes) != 1 ||
		e.Shapes[0] != "inline:animate-javascript-href" {
		t.Fatalf("animate shape entries = %+v", entries)
	}
	for name, body := range map[string]string{
		"abrupt comment":   `<!--><svg onload="x()"></svg>`,
		"abrupt comment 2": `<!---><svg onload="x()"></svg>`,
		"bang comment":     `<!-- note --!><svg onload="x()"></svg>`,
		"known handler":    `<svg onfocusin="x()"></svg>`,
		"foreign handler":  `<svg><foreignObject><div onclick="x()">hi</div></foreignObject></svg>`,
		"script module":    `<svg><script type="module">x()</script></svg>`,
	} {
		entries := wave61Entries("https://app.example.test/page", "", body)
		loud := false
		for _, e := range entries {
			loud = loud || e.Loud
		}
		if !loud {
			t.Errorf("%s: entries = %+v, want loud", name, entries)
		}
	}
	// XML mode: a character-reference newline in the scheme
	// reaches the URL parser, an animate attributeName is
	// camelCase, and HREF/href are distinct attributes.
	entries = wave61Entries("https://app.example.test/pic.svg",
		"image/svg+xml",
		`<svg><a href="java&#10;script:x()">y</a>`+
			`<a HREF="https://app.example.test/" href="javascript:y()">z</a>`+
			`<a><animate attributeName="href" values="javascript:z()"/></a></svg>`)
	if e := verdicts(entries)[VerdictJavaScriptHref]; e.Hits != 3 {
		t.Fatalf("xml entries = %+v, want 3 javascript hrefs", entries)
	}
}

// Lookalikes stay quiet: unknown on* names, data-*
// attributes, javascriptx:, internal space/control in the
// scheme, same-origin/fragment/external image and use
// references (origin is not judged by this package), a
// non-JavaScript script type, animateTransform and an
// attributeName value that names no real attribute. In
// XML, an undefined entity or a literal newline in the
// scheme is not a javascript: target either.
func TestWave61LookalikesQuiet(t *testing.T) {
	for name, body := range map[string]string{
		"onbanana":         `<svg onbanana="x()"></svg>`,
		"data-onload":      `<svg data-onload="x()"></svg>`,
		"data-href":        `<svg><a data-href="javascript:x()">y</a></svg>`,
		"javascriptx":      `<svg><a href="javascriptx:x()">y</a></svg>`,
		"space in scheme":  `<svg><a href="java script:x()">y</a></svg>`,
		"control scheme":   "<svg><a href=\"java\x01script:x()\">y</a></svg>",
		"same origin":      `<svg><image href="https://app.example.test/x.png"/><use href="#icon"/></svg>`,
		"external ref":     `<svg><image href="https://cdn.example.test/x.png"/><use href="https://cdn.example.test/x.svg#y"/></svg>`,
		"loopback ref":     `<svg><image href="http://127.1/x.png"/><image href="http://[::1]/x.png"/></svg>`,
		"script json type": `<svg><script type="application/json">{"x":1}</script></svg>`,
		"animateTransform": `<svg><a><animateTransform attributeName="href" values="javascript:x()"/></a></svg>`,
		"animate HREF":     `<svg><a><animate attributeName="HREF" values="javascript:x()"/></a></svg>`,
	} {
		entries := wave61Entries("https://app.example.test/page", "", body)
		wave61NoLoud(t, name, entries)
		if len(entries) != 1 || entries[0].Verdict != VerdictCleanSVG {
			t.Errorf("%s: entries = %+v, want one clean", name, entries)
		}
	}
	for name, body := range map[string]string{
		"xml undefined entity": `<svg><a href="java&Tab;script:x()">y</a></svg>`,
		"xml literal newline":  "<svg><a href=\"java\nscript:x()\">y</a></svg>",
		"xml abrupt comment":   `<!--><svg onload="x()"></svg>`,
	} {
		entries := wave61Entries("https://app.example.test/pic.svg",
			"image/svg+xml", body)
		wave61NoLoud(t, name, entries)
	}
}

// Identity/method padding (spaces, newline, zero-width)
// aggregates to one entry with no detail-line injection,
// and secrets in userinfo, query, matrix parameters, path
// segments and href values never reach the output.
func TestWave61AggregationAndSecrets(t *testing.T) {
	const secret = "SECRETVALUE123456789"
	entries := Analyze([]models.Exchange{
		{IdentityLabel: " alice ", Method: " post ", Status: 200,
			URL: "https://user:" + secret + "@app.example.test/p%0aFAKE/icon.svg;jsessionid=" + secret + "?token=" + secret,
			ResponseBody: `<svg onload="` + secret + `()">` +
				`<a href="javascript:` + secret + `()">y</a></svg>`},
		{IdentityLabel: "alice\nFAKE", Method: "POST", Status: 200,
			URL:          "https://app.example.test/p%0aFAKE/icon.svg",
			ResponseBody: `<svg onload="x()"></svg>`},
		{IdentityLabel: "alice\u200b", Method: "PO\u200bST", Status: 200,
			URL:          "https://app.example.test/p%0aFAKE/icon.svg",
			ResponseBody: `<svg onload="x()"></svg>`},
	})
	by := verdicts(entries)
	handler := by[VerdictEventHandler]
	if handler.Method != "POST" || handler.Hits != 3 ||
		!reflect.DeepEqual(handler.Identities, []string{"alice"}) {
		t.Fatalf("handler entry = %+v, want one POST/alice x3", handler)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), secret) ||
			strings.Contains(e.Detail(), "\nFAKE") ||
			strings.Contains(e.Template, "\n") {
			t.Fatalf("entry leaks or injects: %+v detail %q", e, e.Detail())
		}
	}
	if handler.Template != "/{redacted}/icon.svg" {
		t.Fatalf("template = %q, want control-bearing segment folded to {redacted}", handler.Template)
	}
}

// Empty/malformed/huge inputs stay bounded and
// deterministic: many comments and raw-text elements do
// not scan quadratically, deep template/SVG nesting is a
// counter, and unicode that changes byte length when
// lower-cased (Kelvin sign) does not shift offsets.
func TestWave61BoundedAndDeterministic(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %+v", entries)
	}
	for _, body := range []string{"", "<svg", "<svg onload=", "<!--",
		"<template><svg onload=", "\x00<svg\x00onload>"} {
		_ = wave61Entries("https://app.example.test/page", "", body)
	}
	body := strings.Repeat("<!--x-->", 10000) +
		strings.Repeat("<script></script>", 5000) +
		strings.Repeat("<template>", 2000) +
		`<svg onload="x()"></svg>` +
		strings.Repeat("</template>", 2000) +
		`<svg><circle r="1"/></svg>`
	start := time.Now()
	entries := wave61Entries("https://app.example.test/page", "", body)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("huge body took %v (quadratic scan?)", elapsed)
	}
	if len(entries) != 1 || entries[0].Verdict != VerdictCleanSVG {
		t.Fatalf("huge entries = %+v, want one clean", entries)
	}
	deep := strings.Repeat("<svg>", 5000) + `<circle onload="x()"/>`
	entries = wave61Entries("https://app.example.test/page", "", deep)
	if _, ok := verdicts(entries)[VerdictEventHandler]; !ok {
		t.Fatalf("deep entries = %+v, want handler", entries)
	}
	// Kelvin signs before the script close tag: the quoted
	// SVG stays inert and the real clean block counts.
	entries = wave61Entries("https://app.example.test/page", "",
		"<script>\u212a\u212a<svg onload=\"x()\"></svg></script>"+
			`<svg><circle r="1"/></svg>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictCleanSVG {
		t.Fatalf("kelvin entries = %+v, want one clean", entries)
	}
	exchanges := []models.Exchange{
		page("https://app.example.test/b.svg", `<svg onload="x()"></svg>`),
		page("https://app.example.test/a", `<svg><script>x()</script></svg>`),
		page("https://app.example.test/a", `<svg><circle r="1"/></svg>`),
	}
	first, second := Analyze(exchanges), Analyze(exchanges)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("non-deterministic:\n%+v\n%+v", first, second)
	}
}
