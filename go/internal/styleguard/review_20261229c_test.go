package styleguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29c: a <template shadowrootmode> is not
// an inert template — declarative shadow DOM moves its
// contents into the host's shadow root at parse time, so
// its <style> blocks and inline styles apply (and fetch)
// exactly like top-level ones. Every template's contents
// were treated as inert, so an http @import inside a
// shadow root was invisible.
func TestReview20261229cShadowRootTemplateStylesApply(t *testing.T) {
	const pageURL = "https://app.example.test/dashboard"
	analyze := func(body string) []Entry {
		return Analyze([]models.Exchange{page(pageURL, body)})
	}
	// Http import in an open shadow root: loud.
	got := analyze(`<div><template shadowrootmode="open">` +
		`<style>@import "http://cdn.example.test/theme.css";</style>` +
		`</template></div>`)
	if len(got) != 1 || got[0].Verdict != VerdictHTTPImport || !got[0].Loud {
		t.Errorf("open shadow http import = %+v, want loud http import", got)
	}
	// Closed shadow root, entity-encoded mode value and
	// upper-case mode value are the same declaration.
	for name, mode := range map[string]string{
		"closed":  "closed",
		"entity":  "&#111;pen",
		"upper":   "OPEN",
		"dupopen": `open" shadowrootmode="banana`,
	} {
		got = analyze(`<div><template shadowrootmode="` + mode + `">` +
			`<style>@import "http://cdn.example.test/theme.css";</style>` +
			`</template></div>`)
		if len(got) != 1 || got[0].Verdict != VerdictHTTPImport || !got[0].Loud {
			t.Errorf("%s shadow http import = %+v, want loud http import", name, got)
		}
	}
	// Inline style url(http) inside a shadow root on an
	// https page: mixed content.
	got = analyze(`<div><template shadowrootmode="open">` +
		`<span style="background:url(http://cdn.example.test/bg.png)"></span>` +
		`</template></div>`)
	if len(got) != 1 || got[0].Verdict != VerdictHTTPURLInHTTPS || got[0].Loud {
		t.Errorf("shadow http url() = %+v, want quiet http-url-in-https", got)
	}
	// A shadow root nested inside a shadow root applies too.
	got = analyze(`<div><template shadowrootmode="open"><span>` +
		`<template shadowrootmode="closed">` +
		`<style>@import "http://cdn.example.test/theme.css";</style>` +
		`</template></span></template></div>`)
	if len(got) != 1 || got[0].Verdict != VerdictHTTPImport || !got[0].Loud {
		t.Errorf("nested shadow http import = %+v, want loud http import", got)
	}
	// Positive controls: a same-origin https import inside
	// a shadow root stays the quiet same-origin shape, and
	// the plain top-level style block still registers.
	got = analyze(`<div><template shadowrootmode="open">` +
		`<style>@import "https://app.example.test/theme.css";</style>` +
		`</template></div>`)
	if len(got) != 1 || got[0].Verdict != VerdictSameOriginImport || got[0].Loud {
		t.Errorf("shadow same-origin import = %+v, want quiet same-origin", got)
	}
	got = analyze(`<style>@import "http://cdn.example.test/theme.css";</style>`)
	if len(got) != 1 || got[0].Verdict != VerdictHTTPImport || !got[0].Loud {
		t.Errorf("plain http import = %+v, want loud http import", got)
	}
	// Benign lookalikes stay quiet: a plain template and a
	// shadow template inside one are inert until cloned, an
	// invalid mode value declares no shadow root, a
	// duplicate mode attribute keeps the first (invalid)
	// value, an inert template inside a shadow root stays
	// inert, and a commented-out shadow template is text.
	for name, body := range map[string]string{
		"plain template": `<template><style>@import "http://cdn.example.test/x.css";</style></template>`,
		"shadow in inert": `<template><div><template shadowrootmode="open">` +
			`<style>@import "http://cdn.example.test/x.css";</style></template></div></template>`,
		"invalid mode": `<div><template shadowrootmode="banana">` +
			`<style>@import "http://cdn.example.test/x.css";</style></template></div>`,
		"duplicate mode first invalid": `<div><template shadowrootmode="banana" shadowrootmode="open">` +
			`<style>@import "http://cdn.example.test/x.css";</style></template></div>`,
		"inert in shadow": `<div><template shadowrootmode="open"><template>` +
			`<style>@import "http://cdn.example.test/x.css";</style></template></template></div>`,
		"commented": `<!-- <div><template shadowrootmode="open">` +
			`<style>@import "http://cdn.example.test/x.css";</style></template></div> -->`,
	} {
		if got = analyze(body); len(got) != 0 {
			t.Errorf("%s = %+v, want no entries", name, got)
		}
	}
}
