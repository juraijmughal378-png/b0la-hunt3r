package styleguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b: an <iframe srcdoc> attribute carries
// a whole nested HTML document the browser renders, style
// blocks and inline styles included. The inventory scanned
// only the outer document, so an http @import inside
// srcdoc — fetched by the browser exactly like a top-level
// one — was invisible, nested srcdoc included.
func TestReview20261229bSrcdocNestedDocument(t *testing.T) {
	const pageURL = "https://app.example.test/dashboard"
	analyze := func(body string) []Entry {
		return Analyze([]models.Exchange{page(pageURL, body)})
	}
	// Http import in a srcdoc style block: loud.
	got := analyze(`<iframe srcdoc="<style>@import 'http://cdn.example.test/theme.css';</style>"></iframe>`)
	if len(got) != 1 || got[0].Verdict != VerdictHTTPImport || !got[0].Loud {
		t.Errorf("srcdoc http import = %+v, want loud http import", got)
	}
	// Inline style url(http) inside srcdoc on an https page:
	// mixed content.
	got = analyze(`<iframe srcdoc="<div style='background:url(http://cdn.example.test/bg.png)'></div>"></iframe>`)
	if len(got) != 1 || got[0].Verdict != VerdictHTTPURLInHTTPS || got[0].Loud {
		t.Errorf("srcdoc http url() = %+v, want quiet http-url-in-https", got)
	}
	// Srcdoc nested inside srcdoc (inner quotes entity-encoded
	// in the outer attribute, as authors must write them).
	got = analyze(`<iframe srcdoc="<iframe srcdoc=&quot;<style>@import 'http://cdn.example.test/theme.css';</style>&quot;></iframe>"></iframe>`)
	if len(got) != 1 || got[0].Verdict != VerdictHTTPImport || !got[0].Loud {
		t.Errorf("nested srcdoc http import = %+v, want loud http import", got)
	}
	// Positive controls: a same-origin https import inside
	// srcdoc stays the quiet same-origin shape; an iframe
	// without srcdoc, a commented-out iframe and an iframe
	// inside a template carry no nested document.
	got = analyze(`<iframe srcdoc="<style>@import 'https://app.example.test/theme.css';</style>"></iframe>`)
	if len(got) != 1 || got[0].Verdict != VerdictSameOriginImport || got[0].Loud {
		t.Errorf("srcdoc same-origin import = %+v, want quiet same-origin", got)
	}
	for name, body := range map[string]string{
		"no srcdoc":   `<iframe src="https://app.example.test/frame"></iframe>`,
		"commented":   `<!-- <iframe srcdoc="<style>@import 'http://cdn.example.test/x.css';</style>"></iframe> -->`,
		"in template": `<template><iframe srcdoc="<style>@import 'http://cdn.example.test/x.css';</style>"></iframe></template>`,
		"empty":       `<iframe srcdoc=""></iframe>`,
	} {
		if got = analyze(body); len(got) != 0 {
			t.Errorf("%s = %+v, want no entries", name, got)
		}
	}
}
