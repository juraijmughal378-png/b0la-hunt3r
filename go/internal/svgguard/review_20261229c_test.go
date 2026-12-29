package svgguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane BG third pass: an SVG carried in a
// nested document — an <iframe srcdoc>, or a data: URL
// loaded as a document by iframe/object/embed — runs its
// script and handlers with the serving origin's
// privileges exactly like inline SVG. Only tags in the
// outer document were scanned, so the nested SVG (the
// attribute value, percent- or base64-encoded) was
// invisible. An SVG loaded as an image (<img>, <use>,
// <image>) never runs script and must stay quiet.
func TestReview20261229cNestedDocumentSVG(t *testing.T) {
	analyze := func(body string) []Entry {
		return Analyze([]models.Exchange{
			page("https://app.example.test/avatar", body),
		})
	}
	// Srcdoc SVG with a handler and with a script: loud.
	entries := analyze(`<iframe srcdoc="<svg onload=alert(1)></svg>"></iframe>`)
	if e, ok := verdicts(entries)[VerdictEventHandler]; !ok || !e.Loud || e.Hits != 1 {
		t.Fatalf("srcdoc handler entries = %+v, want one loud event handler", entries)
	}
	entries = analyze(`<iframe srcdoc="<svg><script>alert(1)</script></svg>"></iframe>`)
	if e, ok := verdicts(entries)[VerdictScriptInSVG]; !ok || !e.Loud || e.Hits != 1 {
		t.Fatalf("srcdoc script entries = %+v, want one loud script", entries)
	}
	// A data: SVG document, percent-encoded in an object
	// and base64-encoded in an embed: loud script.
	entries = analyze(`<object data="data:image/svg+xml,%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E%3C%2Fsvg%3E"></object>`)
	if e, ok := verdicts(entries)[VerdictScriptInSVG]; !ok || !e.Loud {
		t.Fatalf("object data svg entries = %+v, want loud script", entries)
	}
	entries = analyze(`<embed src="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciPjxzY3JpcHQ+YWxlcnQoMSk8L3NjcmlwdD48L3N2Zz4=">`)
	if e, ok := verdicts(entries)[VerdictScriptInSVG]; !ok || !e.Loud {
		t.Fatalf("embed base64 svg entries = %+v, want loud script", entries)
	}
	// A data:text/html document carrying inline SVG, and
	// a srcdoc nested inside a srcdoc: loud handler.
	entries = analyze(`<iframe src="data:text/html,%3Csvg%20onload%3Dalert(1)%3E%3C%2Fsvg%3E"></iframe>`)
	if e, ok := verdicts(entries)[VerdictEventHandler]; !ok || !e.Loud {
		t.Fatalf("iframe data html entries = %+v, want loud event handler", entries)
	}
	entries = analyze(`<iframe srcdoc="<iframe srcdoc=&quot;<svg onload=alert(1)></svg>&quot;></iframe>"></iframe>`)
	if e, ok := verdicts(entries)[VerdictEventHandler]; !ok || !e.Loud || e.Hits != 1 {
		t.Fatalf("nested srcdoc entries = %+v, want one loud event handler", entries)
	}
	// Positive controls: a clean SVG in srcdoc inventories
	// as clean, and the plain inline script SVG stays loud.
	entries = analyze(`<iframe srcdoc="<svg><circle r='1'/></svg>"></iframe>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictCleanSVG || entries[0].Loud {
		t.Fatalf("srcdoc clean entries = %+v, want one clean SVG", entries)
	}
	entries = analyze(`<svg><script>alert(1)</script></svg>`)
	if e, ok := verdicts(entries)[VerdictScriptInSVG]; !ok || !e.Loud {
		t.Fatalf("plain inline entries = %+v, want loud script", entries)
	}
	// Benign lookalikes stay quiet: an SVG loaded as an
	// image runs nothing, a commented-out or templated
	// iframe carries no document, a data:text/plain
	// document is text, and an iframe spelled inside pure
	// SVG content is a foreign element, not a document.
	for name, body := range map[string]string{
		"img data svg":    `<img src="data:image/svg+xml,<svg onload=alert(1)></svg>">`,
		"commented":       `<!-- <iframe srcdoc="<svg onload=alert(1)></svg>"></iframe> -->`,
		"in template":     `<template><iframe srcdoc="<svg onload=alert(1)></svg>"></iframe></template>`,
		"data text plain": `<iframe src="data:text/plain,%3Csvg%20onload%3Dalert(1)%3E"></iframe>`,
		"object https":    `<object data="https://app.example.test/x.svg"></object>`,
	} {
		if entries = analyze(body); len(entries) != 0 {
			t.Fatalf("%s entries = %+v, want no entries", name, entries)
		}
	}
	entries = analyze(`<svg><use href="data:image/svg+xml,<svg onload=alert(1)></svg>"/></svg>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictCleanSVG {
		t.Fatalf("use data svg entries = %+v, want one clean SVG", entries)
	}
	entries = analyze(`<svg><iframe srcdoc="<svg onload=alert(1)></svg>"></iframe></svg>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictCleanSVG {
		t.Fatalf("foreign iframe entries = %+v, want one clean SVG", entries)
	}
}
