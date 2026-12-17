package svgguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 8 (2026-12-16): adversarial FP/TP/boundary/
// unicode/huge shapes, confirmed failing first where noted.

// Only real tags inside a real SVG element count: comments,
// CDATA, text content and attribute values that merely mention
// a handler/script/href are inert.
func TestHardeningQuotedMarkupIsInert(t *testing.T) {
	for _, body := range []string{
		`<!-- <svg onload="x()"><script>x()</script></svg> -->`,
		`<svg title=" onload=x()"><text> onload=y() href="javascript:z()"</text></svg>`,
		`<svg><style>.a{content:" onload=x()"}</style><circle r="1"/></svg>`,
		`<svg><script>var s = " onload=x()";</script></svg>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/page", body),
		})
		if _, ok := verdicts(entries)[VerdictEventHandler]; ok {
			t.Errorf("body %q entries = %+v, want no handler", body, entries)
		}
		if _, ok := verdicts(entries)[VerdictJavaScriptHref]; ok {
			t.Errorf("body %q entries = %+v, want no javascript href", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<svg><script>var s = " onload=x()";</script></svg>`),
	})
	if _, ok := verdicts(entries)[VerdictScriptInSVG]; !ok {
		t.Fatalf("entries = %+v, want script", entries)
	}
	ex := page("https://app.example.test/pic",
		`<svg xmlns="http://www.w3.org/2000/svg"><![CDATA[<script>x()</script>]]></svg>`)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Type", Present: true, Value: "image/svg+xml"},
	}
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictCleanSVG {
		t.Fatalf("CDATA entries = %+v, want clean", entries)
	}
}

// Nested, unclosed and self-closing SVG: a script after an
// inner </svg> is still inside the outer element, an unclosed
// inline <svg onload> executes in a browser (correcting the
// coverage pin that read it as no entry), and <svg/> is one
// clean block.
func TestHardeningNestingAndClosure(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<svg><svg><circle r="1"/></svg><script>x()</script></svg>`),
	})
	if _, ok := verdicts(entries)[VerdictScriptInSVG]; !ok {
		t.Fatalf("nested entries = %+v, want script", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/page", `<svg onload="x()">`),
	})
	if _, ok := verdicts(entries)[VerdictEventHandler]; !ok {
		t.Fatalf("unclosed entries = %+v, want handler", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/page", `<svg/><svg><circle r="1"/></svg>`),
	})
	if e, ok := verdicts(entries)[VerdictCleanSVG]; !ok || e.Hits != 2 {
		t.Fatalf("self-closing entries = %+v, want 2 clean", entries)
	}
}

// Attribute names are exact, the first duplicate wins (as in
// HTML), a > inside a quoted value does not truncate the tag,
// and named entities a browser decodes are judged decoded.
func TestHardeningAttributeExactness(t *testing.T) {
	for _, body := range []string{
		`<svg><a data-href="javascript:x()">y</a></svg>`,
		`<svg data-onload="x()"><circle r="1"/></svg>`,
		`<svg><a href="https://app.example.test/" href="javascript:x()">y</a></svg>`,
		"<svg><a href=\"&nbsp;javascript:x()\">y</a></svg>",
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/page", body),
		})
		for _, e := range entries {
			if e.Loud {
				t.Errorf("body %q entries = %+v, want no loud", body, entries)
			}
		}
	}
	for _, body := range []string{
		`<svg><a href="javascript:x()" href="https://app.example.test/">y</a></svg>`,
		`<svg><a title="a>b" href="javascript:x()">y</a></svg>`,
		`<svg><a href=javascript:x()>y</a></svg>`,
		`<svg><a href='java&Tab;script:x()'>y</a></svg>`,
		`<svg><a href="javascript&colon;x()">y</a></svg>`,
		`<svg><a xlink:href="&#14;javascript:x()">y</a></svg>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/page", body),
		})
		if _, ok := verdicts(entries)[VerdictJavaScriptHref]; !ok {
			t.Errorf("body %q entries = %+v, want javascript href", body, entries)
		}
	}
}

// Served context is decided by the content-type essence, and
// an XML SVG document is case-sensitive: <SCRIPT> and ONLOAD=
// there are unknown names, while the same bytes served as
// HTML execute.
func TestHardeningServedContextAndXMLCase(t *testing.T) {
	mk := func(ct, body string) []Entry {
		ex := page("https://app.example.test/pic", body)
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: "Content-Type", Present: true, Value: ct},
		}
		return Analyze([]models.Exchange{ex})
	}
	entries := mk("image/svg+xml",
		`<svg xmlns="http://www.w3.org/2000/svg"><SCRIPT>x()</SCRIPT><circle ONLOAD="x()"/></svg>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictCleanSVG ||
		entries[0].Shapes[0] != "served:clean" {
		t.Fatalf("XML-case entries = %+v, want served clean", entries)
	}
	entries = mk("text/html; note=image/svg+xml",
		`<svg><script>x()</script></svg>`)
	if e, ok := verdicts(entries)[VerdictScriptInSVG]; !ok ||
		e.Shapes[0] != "inline:script" {
		t.Fatalf("essence entries = %+v, want inline script", entries)
	}
	entries = mk("image/svg+xmlx", `<svg><circle r="1"/></svg>`)
	if e, ok := verdicts(entries)[VerdictCleanSVG]; !ok ||
		e.Shapes[0] != "inline:clean" {
		t.Fatalf("suffix entries = %+v, want inline clean", entries)
	}
	ex := page("https://app.example.test/pic.svg",
		`<svg><SCRIPT>x()</SCRIPT></svg>`)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Type", Present: true, Value: "text/html"},
	}
	entries = Analyze([]models.Exchange{ex})
	if e, ok := verdicts(entries)[VerdictScriptInSVG]; !ok ||
		e.Shapes[0] != "served:script" {
		t.Fatalf("html-served entries = %+v, want served script", entries)
	}
}

// Huge input: many clean blocks plus one loud at the end, an
// unterminated comment, and unicode text stay bounded and
// correctly judged.
func TestHardeningHugeAndUnicode(t *testing.T) {
	body := strings.Repeat("<svg><text>caf\u00e9</text></svg>", 3000) +
		`<svg onload="x()"></svg>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page", body),
	})
	by := verdicts(entries)
	if by[VerdictCleanSVG].Hits != 3000 ||
		by[VerdictEventHandler].Hits != 1 {
		t.Fatalf("entries = %+v, want 3000 clean + 1 handler", entries)
	}
	body = `<!--` + strings.Repeat("x", 100000) + `<svg onload="x()"></svg>`
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/page", body),
	})
	if len(entries) != 0 {
		t.Fatalf("unterminated-comment entries = %+v, want none", entries)
	}
}

// Declaration, processing-instruction, raw-text and
// namespace edges of the tag scanner.
func TestHardeningScannerEdges(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/pic.svg",
			`<?xml version="1.0"?><!DOCTYPE svg [ <!ENTITY x "a>b"> ]>`+
				`<svg xmlns="http://www.w3.org/2000/svg"><circle r="1"/></svg>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCleanSVG {
		t.Fatalf("declaration entries = %+v, want clean", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<textarea><svg onload="x()"></svg></textarea>`+
				`<svg><circle r="1"/></svg></svg>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCleanSVG ||
		entries[0].Hits != 1 {
		t.Fatalf("raw-text entries = %+v, want one clean", entries)
	}
	ex := page("https://app.example.test/pic",
		`<svg:svg xmlns:svg="http://www.w3.org/2000/svg" onload="x()"/>`)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Type", Present: true, Value: "image/svg+xml"},
	}
	entries = Analyze([]models.Exchange{ex})
	if _, ok := verdicts(entries)[VerdictEventHandler]; !ok {
		t.Fatalf("namespaced entries = %+v, want handler", entries)
	}
	// Wave 61 pin change: an unknown on* attribute is not
	// a handler a browser compiles (only known event
	// names are), so oncustomthing= is inert lookalike
	// markup and the block is clean — the wave-8
	// "event-handler:other" expectation was a false loud.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<svg oncustomthing="x()"></svg>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCleanSVG {
		t.Fatalf("unknown-handler entries = %+v, want clean", entries)
	}
}
