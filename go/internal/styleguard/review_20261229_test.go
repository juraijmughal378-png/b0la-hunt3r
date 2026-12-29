package styleguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: a <base href> element rebases every
// relative URL that follows it in the document, CSS
// references included. The inventory resolved relative
// @import/url() references against the page URL only, so
// an https page carrying <base href="http://cdn…/"> and
// a relative @import — which the browser fetches over
// plain http from the CDN — was inventoried as a quiet
// same-origin import instead of the loud http import.
func TestReview20261229BaseHrefResolvesRelativeCSS(t *testing.T) {
	const pageURL = "https://app.example.test/dashboard"
	analyze := func(body string) []Entry {
		return Analyze([]models.Exchange{page(pageURL, body)})
	}
	// Relative import under an http base: loud http import.
	got := analyze(`<base href="http://cdn.example.test/assets/">` +
		`<style>@import "theme.css";</style>`)
	if len(got) != 1 || got[0].Verdict != VerdictHTTPImport || !got[0].Loud {
		t.Errorf("http base + relative import = %+v, want loud http import", got)
	}
	// Relative url() under an http base on an https page:
	// mixed content.
	got = analyze(`<base href="http://cdn.example.test/assets/">` +
		`<div style="background:url(bg.png)"></div>`)
	if len(got) != 1 || got[0].Verdict != VerdictHTTPURLInHTTPS || got[0].Loud {
		t.Errorf("http base + relative url() = %+v, want quiet http-url-in-https", got)
	}
	// Relative import under a cross-origin https base:
	// third-party presentation control, not same-origin.
	got = analyze(`<base href="https://fonts.other.test/assets/">` +
		`<style>@import "theme.css";</style>`)
	if len(got) != 1 || got[0].Verdict != VerdictCrossOriginImport || got[0].Loud {
		t.Errorf("cross-origin base + relative import = %+v, want quiet cross-origin", got)
	}
	// Positive controls: no base and a same-host https
	// base keep the relative import same-origin; a style
	// block before the <base> element is not rebased by
	// it; only the first base with an href counts; and a
	// javascript: base href is ignored by browsers.
	for name, body := range map[string]string{
		"no base":           `<style>@import "theme.css";</style>`,
		"same-host base":    `<base href="https://app.example.test/assets/"><style>@import "theme.css";</style>`,
		"style before base": `<style>@import "theme.css";</style><base href="http://cdn.example.test/">`,
		"second base":       `<base href="https://app.example.test/"><base href="http://cdn.example.test/"><style>@import "theme.css";</style>`,
		"javascript base":   `<base href="javascript:alert(1)"><style>@import "theme.css";</style>`,
		"base without href": `<base target="_blank"><style>@import "theme.css";</style>`,
	} {
		got = analyze(body)
		if len(got) != 1 || got[0].Verdict != VerdictSameOriginImport || got[0].Loud {
			t.Errorf("%s = %+v, want quiet same-origin import", name, got)
		}
	}
	// A base element inside a comment is inert text.
	got = analyze(`<!-- <base href="http://cdn.example.test/"> -->` +
		`<style>@import "theme.css";</style>`)
	if len(got) != 1 || got[0].Verdict != VerdictSameOriginImport {
		t.Errorf("commented base = %+v, want quiet same-origin import", got)
	}
}
