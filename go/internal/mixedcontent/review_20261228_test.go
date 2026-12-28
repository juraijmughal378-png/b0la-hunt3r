package mixedcontent

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-O review (2026-12-28): CSS @import/url() loads and
// a <base href> that downgrades relative subresources are
// mixed content too; CSS comments and quoted strings are
// inert, and an https base keeps relative loads clean.
func TestReview20261228CSSAndBase(t *testing.T) {
	verdicts := func(body string) map[string]bool {
		out := map[string]bool{}
		for _, e := range Analyze([]models.Exchange{{IdentityLabel: "alice",
			Method: "GET", Status: 200, URL: "https://app.example.test/x",
			ResponseBody: body}}) {
			out[e.Verdict] = true
		}
		return out
	}
	if !verdicts(`<script src="http://cdn.example.test/x.js"></script>`)[VerdictActiveHTTP] {
		t.Fatal("positive control lost")
	}
	if !verdicts(`<style>@import "http://cdn.example.test/x.css";</style>`)[VerdictActiveHTTP] {
		t.Error("CSS @import string missed")
	}
	if !verdicts(`<style>@import url(http://cdn.example.test/x.css);</style>`)[VerdictActiveHTTP] {
		t.Error("CSS @import url() missed")
	}
	if !verdicts(`<style>.a{background:url(http://cdn.example.test/x.png)}</style>`)[VerdictPassiveHTTP] {
		t.Error("CSS url() missed")
	}
	if !verdicts(`<div style="background:url('http://cdn.example.test/x.png')"></div>`)[VerdictPassiveHTTP] {
		t.Error("style attribute url() missed")
	}
	if !verdicts(`<base href="http://cdn.example.test/"><script src="/x.js"></script>`)[VerdictActiveHTTP] {
		t.Error("http base + relative script missed")
	}
	if !verdicts(`<base href="http://cdn.example.test/"><img src="x.png">`)[VerdictPassiveHTTP] {
		t.Error("http base + relative img missed")
	}
	if verdicts(`<style>/*@import "http://cdn.example.test/x.css";*/</style>`)[VerdictActiveHTTP] {
		t.Error("CSS comment flagged")
	}
	if verdicts(`<style>.a{content:"url(http://cdn.example.test/x.png)"}</style>`)[VerdictPassiveHTTP] {
		t.Error("CSS quoted string flagged")
	}
	if v := verdicts(`<base href="https://cdn.example.test/"><script src="/x.js"></script>`); v[VerdictActiveHTTP] {
		t.Error("https base flagged active")
	}
}
