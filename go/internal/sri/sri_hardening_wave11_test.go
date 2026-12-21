package sri

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 11 (extra): invalid ports, NBSP
// references, inert style types, CSS-escaped imports,
// preload destinations, the <image> alias, and script
// double-escape.

// A port above 65535 loads nothing and never becomes the
// document base; a leading NBSP makes a reference
// relative instead of trimming away.
func TestWave11InvalidPortAndNBSPQuiet(t *testing.T) {
	for _, body := range []string{
		`<script src="https://cdn.example.net:99999/x.js"></script>`,
		`<script src="https://app.example.test:65536/x.js"></script>`,
		`<base href="https://evil.example.net:99999/"><script src="x.js"></script>`,
		"<script src=\"\u00a0https://cdn.example.net/x.js\"></script>",
		`<script type="` + "\u00a0" + `text/javascript" src="https://cdn.example.net/x.js"></script>`,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Fatalf("%s entries = %+v, want none", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL:          "https://app.example.test:99999/dashboard",
		ResponseBody: `<script src="https://cdn.example.net/x.js"></script>`,
	}})
	if len(entries) != 0 {
		t.Fatalf("invalid-port page entries = %+v, want none", entries)
	}
	// Boundary: 65535 still loads and is cross-origin.
	entries = Analyze([]models.Exchange{page(
		`<script src="https://cdn.example.net:65535/x.js"></script>`)})
	if _, ok := verdicts(entries)[VerdictScriptNoIntegrity]; !ok {
		t.Fatalf("port 65535 entries = %+v, want script loud", entries)
	}
}

// A style block or stylesheet link whose type is not
// text/css is inert; text/css (parameters included)
// still loads.
func TestWave11StyleTypeGuard(t *testing.T) {
	for _, body := range []string{
		`<style type="text/plain">@import "https://cdn.example.net/a.css";</style>`,
		`<svg><style type="text/plain">@import "https://cdn.example.net/a.css";</style></svg>`,
		`<link rel="stylesheet" type="text/plain" href="https://cdn.example.net/a.css">`,
		`<link rel="preload" as="style" type="text/plain" href="https://cdn.example.net/a.css">`,
		`<link rel="preload" as="script" type="text/plain" href="https://cdn.example.net/x.js">`,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Fatalf("%s entries = %+v, want none", body, entries)
		}
	}
	for _, body := range []string{
		`<style type="text/css">@import "https://cdn.example.net/a.css";</style>`,
		`<link rel="stylesheet" type="text/css; charset=utf-8" href="https://cdn.example.net/a.css">`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if _, ok := verdicts(entries)[VerdictStyleNoIntegrity]; !ok {
			t.Fatalf("%s entries = %+v, want style verdict", body, entries)
		}
	}
}

// CSS escapes in the @import keyword and the url()
// function name are the same rule to a browser.
func TestWave11CSSEscapedImports(t *testing.T) {
	for _, body := range []string{
		"<style>@\\69mport \"https://cdn.example.net/a.css\";</style>",
		`<style>@import \75rl("https://cdn.example.net/a.css");</style>`,
		`<style>@import url(https\://cdn.example.net/a.css);</style>`,
		"<style>@\\63harset \"utf-8\"; @import \"https://cdn.example.net/a.css\";</style>",
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if _, ok := verdicts(entries)[VerdictStyleNoIntegrity]; !ok {
			t.Fatalf("%s entries = %+v, want style verdict", body, entries)
		}
	}
	// An escaped lookalike keyword is a different at-rule.
	entries := Analyze([]models.Exchange{page(
		"<style>@\\69mportx \"https://cdn.example.net/a.css\";</style>")})
	if len(entries) != 0 {
		t.Fatalf("importx entries = %+v, want none", entries)
	}
}

// Preload destinations: workers fetch scripts, xslt a
// stylesheet, embed/object active content, an image
// preload may carry imagesrcset, and an unknown
// destination preloads nothing.
func TestWave11PreloadDestinations(t *testing.T) {
	loud := map[string]string{
		`<link rel="preload" as="worker" href="https://cdn.example.net/w.js">`:          VerdictScriptNoIntegrity,
		`<link rel="preload" as="serviceworker" href="https://cdn.example.net/w.js">`:   VerdictScriptNoIntegrity,
		`<link rel="preload" as="xslt" href="https://cdn.example.net/a.xsl">`:           VerdictStyleNoIntegrity,
		`<link rel="preload" as="embed" href="http://cdn.example.net/e.swf">`:           VerdictMixedActive,
		`<link rel="preload" as="image" imagesrcset="http://img.example.net/p.png 1x">`: VerdictMixedPassive,
	}
	for body, want := range loud {
		entries := Analyze([]models.Exchange{page(body)})
		if _, ok := verdicts(entries)[want]; !ok {
			t.Fatalf("%s entries = %+v, want %s", body, entries, want)
		}
	}
	entries := Analyze([]models.Exchange{page(
		`<link rel="preload" as="banana" href="http://cdn.example.net/x">`)})
	if len(entries) != 0 {
		t.Fatalf("unknown destination entries = %+v, want none", entries)
	}
}

// <image> parses as <img> in HTML content, and the
// obsolete background attribute loads from table rows
// and row groups too.
func TestWave11ImageAliasAndRowBackground(t *testing.T) {
	for _, body := range []string{
		`<image src="http://img.example.net/p.png">`,
		`<table><tr background="http://img.example.net/bg.png"><td>x</td></tr></table>`,
		`<table><tbody background="http://img.example.net/bg.png"><tr><td>x</td></tr></tbody></table>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if _, ok := verdicts(entries)[VerdictMixedPassive]; !ok {
			t.Fatalf("%s entries = %+v, want mixed passive", body, entries)
		}
	}
}

// Script double-escape: markup between the inner
// </script> and --> is still script text, while a real
// script after the outer close counts.
func TestWave11ScriptDoubleEscape(t *testing.T) {
	body := `<script><!--<script></script>` +
		`<script src="https://cdn.example.net/x.js"></script>--></script>`
	if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
		t.Fatalf("double-escaped entries = %+v, want none", entries)
	}
	body += `<script src="https://cdn.example.net/y.js"></script>`
	entries := Analyze([]models.Exchange{page(body)})
	got, ok := verdicts(entries)[VerdictScriptNoIntegrity]
	if !ok || got.Hits != 1 || strings.Join(got.Hosts, ",") != "cdn.example.net" {
		t.Fatalf("after double-escape entries = %+v, want one loud hit", entries)
	}
	// Escape end without double-escape: --> returns to
	// normal script data and the next close ends it.
	body = `<script><!-- x --></script>` +
		`<script src="https://cdn.example.net/z.js"></script>`
	entries = Analyze([]models.Exchange{page(body)})
	if got, ok := verdicts(entries)[VerdictScriptNoIntegrity]; !ok || got.Hits != 1 {
		t.Fatalf("escape-end entries = %+v, want one loud hit", entries)
	}
}
