package mixedcontent

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: CSS identifiers may carry escapes,
// so @\69mport is the @import at-rule and u\72l(...) /
// \75rl(...) are the url() function — a browser loads
// them exactly like the plain spellings.
func TestReview20261229CSSEscapedIdentifiers(t *testing.T) {
	has := func(body, verdict string) bool {
		for _, e := range Analyze([]models.Exchange{
			page("https://app.example.test/x", body)}) {
			if e.Verdict == verdict {
				return true
			}
		}
		return false
	}
	if !has(`<style>@import "http://cdn.example.test/x.css";</style>`,
		VerdictActiveHTTP) {
		t.Fatal("positive control lost")
	}
	for name, body := range map[string]string{
		"escaped import":      `<style>@\69mport "http://cdn.example.test/x.css";</style>`,
		"escaped import url":  `<style>@im\70ort url(http://cdn.example.test/x.css);</style>`,
		"escaped import term": `<style>@\69 mport "http://cdn.example.test/x.css";</style>`,
	} {
		if !has(body, VerdictActiveHTTP) {
			t.Errorf("%s active http load missed", name)
		}
	}
	for name, body := range map[string]string{
		"escaped url":      `<style>.a{background:u\72l(http://cdn.example.test/x.png)}</style>`,
		"escaped url head": `<style>.a{background:\75rl(http://cdn.example.test/x.png)}</style>`,
		"style attr":       `<div style="background:u\72l('http://cdn.example.test/x.png')"></div>`,
	} {
		if !has(body, VerdictPassiveHTTP) {
			t.Errorf("%s passive http load missed", name)
		}
	}
	// Inert controls: the escaped spellings inside a CSS
	// comment or quoted string load nothing, and an https
	// escaped url() stays the quiet good shape.
	for name, body := range map[string]string{
		"comment": `<style>/*@\69mport "http://cdn.example.test/x.css";*/</style>`,
		"string":  `<style>.a{content:"u\72l(http://cdn.example.test/x.png)"}</style>`,
	} {
		if has(body, VerdictActiveHTTP) || has(body, VerdictPassiveHTTP) {
			t.Errorf("%s control flagged", name)
		}
	}
	if !has(`<style>.a{background:u\72l(https://cdn.example.test/x.png)}</style>`,
		VerdictHTTPSSubresource) {
		t.Error("https escaped url() good shape missed")
	}
}
