package svgguard

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 12 AE: foreign-content parsing. In pure
// SVG/MathML content the HTML raw-text names are ordinary
// elements and CDATA is character data; at HTML
// integration points (foreignObject/desc/title,
// annotation-xml) HTML rules apply again; in HTML content
// a CDATA opener is a bogus comment. Each shape below was
// confirmed against the pre-fix scanner first (false
// quiet or false loud).

func wave12Entries(url, ct, body string) []Entry {
	ex := page(url, body)
	if ct != "" {
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: "Content-Type", Present: true, Value: ct},
		}
	}
	return Analyze([]models.Exchange{ex})
}

func wave12NoLoud(t *testing.T, name string, entries []Entry) {
	t.Helper()
	for _, e := range entries {
		if e.Loud {
			t.Errorf("%s: entries = %+v, want no loud", name, entries)
		}
	}
}

// A script element nested in an ordinary foreign element
// (textarea/noscript/xmp/iframe/style) or in an
// integration point (title/desc) is an element a browser
// builds and runs, not raw text.
func TestWave12AEForeignContentScriptLoud(t *testing.T) {
	for name, body := range map[string]string{
		"title":    `<svg><title><script>x()</script></title></svg>`,
		"desc":     `<svg><desc><script>x()</script></desc></svg>`,
		"textarea": `<svg><textarea><script>x()</script></textarea></svg>`,
		"noscript": `<svg><noscript><script>x()</script></noscript></svg>`,
		"xmp":      `<svg><xmp><script>x()</script></xmp></svg>`,
		"iframe":   `<svg><iframe><script>x()</script></iframe></svg>`,
		"style":    `<svg><style><script>x()</script></style></svg>`,
		"plaintext": `<svg><plaintext><circle onclick="x()"/>` +
			`</svg>`,
	} {
		entries := wave12Entries("https://app.example.test/page", "", body)
		loud := false
		for _, e := range entries {
			loud = loud || e.Loud
		}
		if !loud {
			t.Errorf("%s: entries = %+v, want loud", name, entries)
		}
	}
	// Handler inside an integration point counts; the
	// same handler spelled in an HTML title does not.
	entries := wave12Entries("https://app.example.test/page", "",
		`<svg><title><div onclick="x()">y</div></title></svg>`)
	if _, ok := verdicts(entries)[VerdictEventHandler]; !ok {
		t.Fatalf("title handler entries = %+v", entries)
	}
	// Script content itself stays script data: markup
	// spelled in an SVG script string is not an element.
	entries = wave12Entries("https://app.example.test/page", "",
		`<svg><script>var s = "<circle onclick='x()'>";</script></svg>`)
	if e := verdicts(entries)[VerdictScriptInSVG]; e.Hits != 1 ||
		len(entries) != 1 {
		t.Fatalf("script string entries = %+v, want one script hit", entries)
	}
	// A plain SVG style block is still clean coverage.
	entries = wave12Entries("https://app.example.test/page", "",
		`<svg><style>.a { fill: red; }</style><circle r="1"/></svg>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictCleanSVG {
		t.Fatalf("clean style entries = %+v, want one clean", entries)
	}
}

// CDATA is character data only in XML and pure foreign
// content. In HTML content and at integration points the
// opener is a bogus comment ending at the first ">", so
// markup after it is live.
func TestWave12AECDATAContexts(t *testing.T) {
	loud := map[string]string{
		"html content": `<![CDATA[ > <svg onload="x()"></svg> ]]>`,
		"foreignObject": `<svg><foreignObject><![CDATA[ > ` +
			`<div onclick="x()">y</div>]]></foreignObject></svg>`,
		"template": `<template><![CDATA[> </template>` +
			`<svg onload="x()"></svg>`,
	}
	for name, body := range loud {
		entries := wave12Entries("https://app.example.test/page", "", body)
		found := false
		for _, e := range entries {
			found = found || e.Loud
		}
		if !found {
			t.Errorf("%s: entries = %+v, want loud", name, entries)
		}
	}
	quiet := map[string]string{
		"inside svg": `<svg><![CDATA[<script>x()</script>]]>` +
			`<circle r="1"/></svg>`,
		"inside math": `<math><![CDATA[> <svg onload="x()">]]>` +
			`</math><svg><circle r="1"/></svg>`,
	}
	for name, body := range quiet {
		entries := wave12Entries("https://app.example.test/page", "", body)
		wave12NoLoud(t, name, entries)
	}
	// Live markup after a foreign CDATA section counts.
	entries := wave12Entries("https://app.example.test/page", "",
		`<svg><![CDATA[<circle r="1"/>]]><circle onclick="x()"/></svg>`)
	if _, ok := verdicts(entries)[VerdictEventHandler]; !ok {
		t.Fatalf("after cdata entries = %+v, want handler", entries)
	}
}

// Integration state is restored across a nested svg: a
// self-closing script inside it is acknowledged, and
// HTML content after it is HTML again. Nested desc does
// not pop the outer integration point early.
func TestWave12AEIntegrationNesting(t *testing.T) {
	entries := wave12Entries("https://app.example.test/page", "",
		`<svg><foreignObject><svg><script/></svg>`+
			`<div onclick="x()">y</div></foreignObject></svg>`)
	by := verdicts(entries)
	if by[VerdictScriptInSVG].Hits != 1 ||
		by[VerdictEventHandler].Hits != 1 {
		t.Fatalf("nested svg entries = %+v, want script+handler", entries)
	}
	// Title inside desc is HTML RCDATA: quoted SVG inert,
	// real handler after desc counts.
	entries = wave12Entries("https://app.example.test/page", "",
		`<svg><desc><title><circle onclick="x()"/></title></desc>`+
			`<circle onclick="y()"/></svg>`)
	if e := verdicts(entries)[VerdictEventHandler]; e.Hits != 1 {
		t.Fatalf("desc title entries = %+v, want one handler", entries)
	}
	// Nested desc close does not end the outer desc:
	// textarea content there is still RCDATA.
	entries = wave12Entries("https://app.example.test/page", "",
		`<svg><desc><desc></desc><textarea><script>x()</script>`+
			`</textarea></desc><circle r="1"/></svg>`)
	wave12NoLoud(t, "nested desc textarea", entries)
	// MathML annotation-xml with an HTML encoding is an
	// integration point; without it, it is not.
	entries = wave12Entries("https://app.example.test/page", "",
		`<math><annotation-xml encoding="text/html"><title>`+
			`<svg onload="x()"></svg></title></annotation-xml></math>`)
	if len(entries) != 0 {
		t.Fatalf("annotation title entries = %+v, want none", entries)
	}
	entries = wave12Entries("https://app.example.test/page", "",
		`<math><annotation-xml encoding="text/html">`+
			`<svg onload="x()"></svg></annotation-xml></math>`)
	if _, ok := verdicts(entries)[VerdictEventHandler]; !ok {
		t.Fatalf("annotation svg entries = %+v, want handler", entries)
	}
}

// animate attributeType="CSS" retargets no link; a
// namespace-prefixed href in XML is the xlink attribute
// under another prefix, while in HTML only xlink:href is.
func TestWave12AEAnimateAndPrefixedHref(t *testing.T) {
	entries := wave12Entries("https://app.example.test/page", "",
		`<svg><a><animate attributeName="href" attributeType="CSS" `+
			`values="javascript:x()"/></a></svg>`)
	wave12NoLoud(t, "animate CSS type", entries)
	entries = wave12Entries("https://app.example.test/page", "",
		`<svg><a><animate attributeName="href" attributeType="XML" `+
			`values="javascript:x()"/></a></svg>`)
	if _, ok := verdicts(entries)[VerdictJavaScriptHref]; !ok {
		t.Fatalf("animate XML type entries = %+v, want javascript href", entries)
	}
	entries = wave12Entries("https://app.example.test/pic.svg",
		"image/svg+xml",
		`<svg xmlns:x="http://www.w3.org/1999/xlink">`+
			`<a x:href="javascript:x()">y</a>`+
			`<a><animate attributeName="x:href" `+
			`values="javascript:y()"/></a></svg>`)
	if e := verdicts(entries)[VerdictJavaScriptHref]; e.Hits != 2 {
		t.Fatalf("xml prefixed href entries = %+v, want 2 hits", entries)
	}
	entries = wave12Entries("https://app.example.test/page", "",
		`<svg><a x:href="javascript:x()">y</a></svg>`)
	wave12NoLoud(t, "html prefixed href", entries)
}

// Newer global handler names compile too, and a .svgz
// path with no content type is a served XML SVG.
func TestWave12AEHandlersAndSvgz(t *testing.T) {
	for _, body := range []string{
		`<svg onbeforexrselect="x()"></svg>`,
		`<svg oncommand="x()"></svg>`,
	} {
		entries := wave12Entries("https://app.example.test/page", "", body)
		if _, ok := verdicts(entries)[VerdictEventHandler]; !ok {
			t.Errorf("%s: entries = %+v, want handler", body, entries)
		}
	}
	entries := wave12Entries("https://app.example.test/pic.svgz", "",
		`<svg><a HREF="https://app.example.test/" `+
			`href="javascript:x()">y</a></svg>`)
	e := verdicts(entries)[VerdictJavaScriptHref]
	if e.Hits != 1 || len(e.Shapes) != 1 ||
		e.Shapes[0] != "served:javascript-href" {
		t.Fatalf("svgz entries = %+v, want one served javascript href", entries)
	}
}

// Zero-width/bidi dressing in a path segment cannot split
// a template or inject into the detail line.
func TestWave12AETemplateDressing(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/pa\u200bge\u202e/icon.svg",
			`<svg onload="x()"></svg>`),
		page("https://app.example.test/page/icon.svg",
			`<svg onload="x()"></svg>`),
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		entries[0].Template != "/page/icon.svg" {
		t.Fatalf("entries = %+v, want one /page/icon.svg x2", entries)
	}
	if strings.ContainsAny(entries[0].Detail(), "\u200b\u202e") {
		t.Fatalf("detail carries dressing: %q", entries[0].Detail())
	}
}

// Deep integration/math nesting is counters and stacks,
// not recursion, and stays deterministic.
func TestWave12AEBoundedDeterministic(t *testing.T) {
	body := strings.Repeat("<math><mi>", 1000) +
		strings.Repeat("</mi></math>", 1000) +
		strings.Repeat("<svg><desc>", 1000) +
		`<circle onclick="x()"/>` +
		strings.Repeat("</desc></svg>", 1000)
	start := time.Now()
	entries := wave12Entries("https://app.example.test/page", "", body)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("deep body took %v (quadratic scan?)", elapsed)
	}
	if _, ok := verdicts(entries)[VerdictEventHandler]; !ok {
		t.Fatalf("deep entries = %+v, want handler", entries)
	}
	exchanges := []models.Exchange{
		page("https://app.example.test/a",
			`<svg><title><script>x()</script></title></svg>`),
		page("https://app.example.test/b.svg",
			`<svg><circle r="1"/></svg>`),
	}
	if first, second := Analyze(exchanges), Analyze(exchanges); !reflect.DeepEqual(first, second) {
		t.Fatalf("non-deterministic:\n%+v\n%+v", first, second)
	}
}
