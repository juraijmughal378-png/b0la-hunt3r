package svgguard

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 42 (reviewer second pass): breakout
// start tags, live foreign template elements, and
// slash-space self-closing. Each shape below was
// confirmed against the pre-fix scanner first (false
// loud or false quiet).

func wave42NoLoud(t *testing.T, name string, entries []Entry) {
	t.Helper()
	for _, e := range entries {
		if e.Loud {
			t.Errorf("%s: entries = %+v, want no loud", name, entries)
		}
	}
}

// A breakout start tag in pure foreign content pops the
// parser out of the SVG: the tag itself is an HTML
// element (its handlers are not SVG handlers) and what
// follows is no longer inside the SVG block. The block
// left behind is clean coverage.
func TestWave42BreakoutTags(t *testing.T) {
	for name, body := range map[string]string{
		"div script": `<svg><div><script>x()</script></div>` +
			`<circle onclick="y()"/></svg>`,
		"img onerror": `<svg><img src=x onerror="x()">` +
			`<circle onclick="y()"/></svg>`,
		"p handler": `<svg><p onclick="x()">t</p>` +
			`<circle onclick="y()"/></svg>`,
		"br": `<svg><circle r="1"/><br><circle onclick="y()"/></svg>`,
		"font color": `<svg><font color="red" onclick="x()">` +
			`<circle onclick="y()"/></svg>`,
		"font size": `<svg><font size="3"><circle onclick="y()"/></svg>`,
		"table":     `<svg><table><tr><td><circle onclick="y()"/></td></tr></table></svg>`,
	} {
		entries := wave12Entries("https://app.example.test/page", "", body)
		wave42NoLoud(t, name, entries)
		if len(entries) != 1 || entries[0].Verdict != VerdictCleanSVG {
			t.Errorf("%s: entries = %+v, want one clean", name, entries)
		}
	}
	// A plain font is an SVG element and stays; a div at
	// an integration point is ordinary HTML content.
	for name, body := range map[string]string{
		"font plain": `<svg><font onclick="x()">` +
			`<circle onclick="y()"/></svg>`,
		"foreignObject div": `<svg><foreignObject>` +
			`<div onclick="x()">y</div></foreignObject>` +
			`<circle onclick="y()"/></svg>`,
		"desc div": `<svg><desc><div onclick="x()">y</div></desc>` +
			`<circle onclick="y()"/></svg>`,
		"math text div": `<math><mi><div onclick="x()">y</div></mi></math>` +
			`<svg><circle onclick="y()"/></svg>`,
	} {
		entries := wave12Entries("https://app.example.test/page", "", body)
		if _, ok := verdicts(entries)[VerdictEventHandler]; !ok {
			t.Errorf("%s: entries = %+v, want handler", name, entries)
		}
	}
	// After a breakout a fresh SVG block still counts.
	entries := wave12Entries("https://app.example.test/page", "",
		`<svg><div></div><svg onload="x()"></svg>`)
	by := verdicts(entries)
	if by[VerdictEventHandler].Hits != 1 ||
		by[VerdictCleanSVG].Hits != 1 {
		t.Fatalf("breakout then svg entries = %+v", entries)
	}
	// Breakout from MathML restores HTML CDATA rules:
	// the opener is a bogus comment and the SVG after it
	// is live.
	entries = wave12Entries("https://app.example.test/page", "",
		`<math><div><![CDATA[> <svg onload="x()"></svg> ]]></div></math>`)
	if _, ok := verdicts(entries)[VerdictEventHandler]; !ok {
		t.Fatalf("math breakout entries = %+v, want handler", entries)
	}
	// Breakout from a nested SVG inside a foreignObject
	// lands back at the integration point, where CDATA
	// is a bogus comment and handlers still count.
	entries = wave12Entries("https://app.example.test/page", "",
		`<svg><foreignObject><svg><div><![CDATA[> `+
			`<span onclick="x()">y</span> ]]></div></svg>`+
			`</foreignObject></svg>`)
	by = verdicts(entries)
	if by[VerdictEventHandler].Hits != 1 ||
		by[VerdictForeignObject].Hits != 1 {
		t.Fatalf("nested breakout entries = %+v", entries)
	}
	// In XML there is no breakout: a div inside a served
	// SVG is an element in the document and the script
	// after it runs.
	entries = wave12Entries("https://app.example.test/pic.svg",
		"image/svg+xml",
		`<svg><div><script>x()</script></div></svg>`)
	if _, ok := verdicts(entries)[VerdictScriptInSVG]; !ok {
		t.Fatalf("xml div entries = %+v, want script", entries)
	}
}

// Only an HTML template element has inert contents. A
// template in pure SVG/MathML content is an ordinary
// foreign element whose children are live; a template
// at an integration point stays inert.
func TestWave42ForeignTemplateLive(t *testing.T) {
	entries := wave12Entries("https://app.example.test/page", "",
		`<svg><template><script>x()</script>`+
			`<circle onclick="y()"/></template></svg>`)
	by := verdicts(entries)
	if by[VerdictScriptInSVG].Hits != 1 ||
		by[VerdictEventHandler].Hits != 1 {
		t.Fatalf("svg template entries = %+v", entries)
	}
	entries = wave12Entries("https://app.example.test/page", "",
		`<math><template><svg onload="x()"></svg></template></math>`)
	if _, ok := verdicts(entries)[VerdictEventHandler]; !ok {
		t.Fatalf("math template entries = %+v, want handler", entries)
	}
	entries = wave12Entries("https://app.example.test/page", "",
		`<svg><foreignObject><template><svg onload="x()"></svg>`+
			`</template></foreignObject></svg>`)
	wave42NoLoud(t, "foreignObject template", entries)
	entries = wave12Entries("https://app.example.test/page", "",
		`<template><svg onload="x()"></svg></template>`)
	if len(entries) != 0 {
		t.Fatalf("html template entries = %+v, want none", entries)
	}
}

// A self-closing slash must be immediately before >:
// <svg / > is an open SVG element and <script / > inside
// it still opens script data.
func TestWave42SlashSpaceNotSelfClosing(t *testing.T) {
	entries := wave12Entries("https://app.example.test/page", "",
		`<svg / ><circle onclick="x()"/></svg>`)
	if _, ok := verdicts(entries)[VerdictEventHandler]; !ok {
		t.Fatalf("svg slash-space entries = %+v, want handler", entries)
	}
	entries = wave12Entries("https://app.example.test/page", "",
		`<svg><script / >var s = "<circle onclick='x()'>";`+
			`</script></svg>`)
	if e := verdicts(entries)[VerdictScriptInSVG]; e.Hits != 1 ||
		len(entries) != 1 {
		t.Fatalf("script slash-space entries = %+v, want one script", entries)
	}
}

// Deep breakout/template nesting stays bounded and
// deterministic.
func TestWave42BoundedDeterministic(t *testing.T) {
	body := strings.Repeat("<svg><template>", 1000) +
		`<circle onclick="x()"/>` +
		strings.Repeat("</template></svg>", 1000) +
		strings.Repeat("<math><mi>", 1000) +
		strings.Repeat("</mi></math>", 1000)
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
			`<svg><div></div><svg onload="x()"></svg>`),
		page("https://app.example.test/b",
			`<svg><template><script>x()</script></template></svg>`),
	}
	if first, second := Analyze(exchanges), Analyze(exchanges); !reflect.DeepEqual(first, second) {
		t.Fatalf("non-deterministic:\n%+v\n%+v", first, second)
	}
}
