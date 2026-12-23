package styleguard

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 12 AE: unicode-safe HTML scanning,
// escaped-punctuation CSS lexing, @import syntax and
// context, style type/disabled, content-type essence,
// and URL whitespace trimming. Each shape below was
// confirmed against the pre-fix scanner first.

func wave12Entries(url, ct, body string) []Entry {
	ex := page(url, body)
	if ct != "" {
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: "Content-Type", Present: true, Value: ct},
		}
	}
	return Analyze([]models.Exchange{ex})
}

func wave12Has(entries []Entry, verdict string) bool {
	_, ok := verdicts(entries)[verdict]
	return ok
}

// Unicode that changes byte length when lower-cased
// (Kelvin sign, dotted capital I) before or inside a
// raw-text element must not shift the offsets used to
// find its close tag or the following style block.
func TestWave12AEUnicodeOffsets(t *testing.T) {
	for name, body := range map[string]string{
		"kelvin in script": "<script>\u212a\u212a</script>" +
			`<style>@import "http://cdn.example.test/x.css";</style>`,
		"kelvin before script": "\u212a\u212a\u212a<script>x</script>" +
			`<style>@import "http://cdn.example.test/x.css";</style>`,
		"dotted I in script": "<script>\u0130\u0130</script>" +
			`<style>@import "http://cdn.example.test/x.css";</style>`,
		// Wave 42: a bare ident before @import makes it a
		// dropped late import, so the Kelvin sign rides
		// in an allowed @layer statement instead.
		"kelvin in style": "<style>@layer \u212a; @import " +
			`"http://cdn.example.test/x.css";</style>`,
		"kelvin in template": "<template>\u212a<p>x</p></template>" +
			`<style>@import "http://cdn.example.test/x.css";</style>`,
	} {
		entries := wave12Entries("https://app.example.test/home", "", body)
		if !wave12Has(entries, VerdictHTTPImport) {
			t.Errorf("%s: entries = %+v, want http import", name, entries)
		}
	}
	// Quoted style markup after unicode stays inert.
	entries := wave12Entries("https://app.example.test/home", "",
		"<script>\u212avar s = \"<style>@import "+
			`'http://cdn.example.test/x.css';</style>";</script>`)
	if len(entries) != 0 {
		t.Fatalf("quoted entries = %+v, want none", entries)
	}
}

// An escaped punctuation character is an identifier
// character, not syntax: \@import, expression\( and
// url\( are inert, and a literal placeholder spelling in
// the source cannot forge a string reference. Escaped
// punctuation inside a real reference still decodes.
func TestWave12AEEscapedPunctuation(t *testing.T) {
	inert := []string{
		`<style>\@import "http://cdn.example.test/x.css";</style>`,
		`<style>\40 import "http://cdn.example.test/x.css";</style>`,
		`<style>a { width: expression\(x); }</style>`,
		`<style>a { background: url\(http://cdn.example.test/x.png); }</style>`,
		"<style>a { content: \"/base.css\"; } @import \x010\x02;</style>",
	}
	for _, body := range inert {
		if entries := wave12Entries("https://app.example.test/home", "", body); len(entries) != 0 {
			t.Errorf("inert %q: entries = %+v, want none", body, entries)
		}
	}
	live := map[string]string{
		"escaped colon": `<style>a { background: ` +
			`url(http\://cdn.example.test/x.png); }</style>`,
		"escaped paren in url": `<style>a { background: ` +
			`url(http://cdn.example.test/a\)b.png); }</style>`,
		"escaped ident": `<style>@\69 mport ` +
			`"http://cdn.example.test/x.css";</style>`,
	}
	for name, body := range live {
		entries := wave12Entries("https://app.example.test/home", "", body)
		if len(entries) == 0 {
			t.Errorf("%s: entries = %+v, want a verdict", name, entries)
		}
	}
}

// An @import target must be a string or url() token, and
// @import inside a style attribute is never fetched.
// Other inline-style shapes still count.
func TestWave12AEImportSyntaxAndContext(t *testing.T) {
	inert := []string{
		`<style>@import http://cdn.example.test/x.css;</style>`,
		`<style>@import url (http://cdn.example.test/x.css);</style>`,
		`<div style="@import url(http://cdn.example.test/x.css)"></div>`,
		`<div style="@import 'http://cdn.example.test/x.css'"></div>`,
	}
	for _, body := range inert {
		if entries := wave12Entries("https://app.example.test/home", "", body); len(entries) != 0 {
			t.Errorf("inert %q: entries = %+v, want none", body, entries)
		}
	}
	for name, body := range map[string]string{
		"string":            `<style>@import "http://cdn.example.test/x.css";</style>`,
		"url bare":          `<style>@import url(http://cdn.example.test/x.css);</style>`,
		"url quoted":        `<style>@import url("http://cdn.example.test/x.css");</style>`,
		"inline expression": `<div style="width: expression(x)"></div>`,
		"inline http url": `<div style="background: ` +
			`url(http://cdn.example.test/x.png)"></div>`,
	} {
		entries := wave12Entries("https://app.example.test/home", "", body)
		if len(entries) == 0 {
			t.Errorf("%s: entries = %+v, want a verdict", name, entries)
		}
	}
}

// A style element with a non-CSS or parameterised type,
// or disabled, is not applied. Exactly text/css (any
// case), empty or absent type applies.
func TestWave12AEStyleTypeAndDisabled(t *testing.T) {
	for _, body := range []string{
		`<style type="text/plain">@import "http://cdn.example.test/x.css";</style>`,
		`<style type="text/css; charset=utf-8">@import "http://cdn.example.test/x.css";</style>`,
		`<style disabled>@import "http://cdn.example.test/x.css";</style>`,
	} {
		if entries := wave12Entries("https://app.example.test/home", "", body); len(entries) != 0 {
			t.Errorf("inert %q: entries = %+v, want none", body, entries)
		}
	}
	for _, body := range []string{
		`<style type="text/css">@import "http://cdn.example.test/x.css";</style>`,
		`<style type="TEXT/CSS">@import "http://cdn.example.test/x.css";</style>`,
		`<style type="">@import "http://cdn.example.test/x.css";</style>`,
	} {
		entries := wave12Entries("https://app.example.test/home", "", body)
		if !wave12Has(entries, VerdictHTTPImport) {
			t.Errorf("live %q: entries = %+v, want http import", body, entries)
		}
	}
}

// Served CSS is decided by content-type essence: a note
// parameter does not make a stylesheet, and a .css path
// served as text/html is an HTML document.
func TestWave12AEServedCSSEssence(t *testing.T) {
	entries := wave12Entries("https://app.example.test/home",
		"text/html; note=text/css",
		`<style>@import "http://cdn.example.test/x.css";</style>`)
	if e := verdicts(entries)[VerdictHTTPImport]; len(e.Shapes) != 1 ||
		e.Shapes[0] != "style-block:import:http" {
		t.Fatalf("note param entries = %+v, want style-block import", entries)
	}
	entries = wave12Entries("https://app.example.test/x.css", "text/html",
		`<p>@import "http://cdn.example.test/x.css";</p>`)
	if len(entries) != 0 {
		t.Fatalf("css path html entries = %+v, want none", entries)
	}
	entries = wave12Entries("https://app.example.test/x.css", "text/html",
		`<style>@import "http://cdn.example.test/x.css";</style>`)
	if e := verdicts(entries)[VerdictHTTPImport]; len(e.Shapes) != 1 ||
		e.Shapes[0] != "style-block:import:http" {
		t.Fatalf("css path html style entries = %+v", entries)
	}
	for _, ct := range []string{"text/css; charset=utf-8", "TEXT/CSS"} {
		entries = wave12Entries("https://app.example.test/x",
			ct, `@import "http://cdn.example.test/x.css";`)
		if e := verdicts(entries)[VerdictHTTPImport]; len(e.Shapes) != 1 ||
			e.Shapes[0] != "served-css:import:http" {
			t.Errorf("ct %s entries = %+v, want served-css import", ct, entries)
		}
	}
}

// URL whitespace is C0/space only: a leading control
// before javascript: is stripped by the URL parser, a
// non-breaking space is not and keeps the target
// relative.
func TestWave12AEURLWhitespace(t *testing.T) {
	entries := wave12Entries("https://app.example.test/home", "",
		`<style>a { background: url("\1 javascript:x"); }</style>`)
	if !wave12Has(entries, VerdictDangerousCSS) {
		t.Fatalf("c0 javascript entries = %+v, want dangerous", entries)
	}
	entries = wave12Entries("https://app.example.test/home", "",
		"<style>a { background: url(\"\u00a0javascript:x\"); }</style>")
	if wave12Has(entries, VerdictDangerousCSS) {
		t.Fatalf("nbsp javascript entries = %+v, want no dangerous", entries)
	}
	entries = wave12Entries("https://app.example.test/home", "",
		"<style>@import \"\u00a0http://cdn.example.test/x.css\";</style>")
	if wave12Has(entries, VerdictHTTPImport) {
		t.Fatalf("nbsp import entries = %+v, want no http import", entries)
	}
	entries = wave12Entries("https://app.example.test/home", "",
		"<style>a { background: url(\"\u00a0http://cdn.example.test/x.png\"); }</style>")
	if len(entries) != 0 {
		t.Fatalf("nbsp url entries = %+v, want none", entries)
	}
}

// Host canonicalisation folds a trailing dot and
// percent-decoded case, so the same host is same-origin.
func TestWave12AEHostCanonicalisation(t *testing.T) {
	entries := wave12Entries("https://app.example.test/home", "",
		`<style>@import "https://app.example.test./x.css";</style>`)
	if !wave12Has(entries, VerdictSameOriginImport) ||
		wave12Has(entries, VerdictCrossOriginImport) {
		t.Fatalf("trailing dot entries = %+v, want same-origin", entries)
	}
	if canonicalHost("%41PP.example.test.") != "app.example.test" ||
		canonicalHost("[0:0:0:0:0:0:0:1]") != "::1" {
		t.Fatalf("canonicalHost folding mismatch")
	}
}

// Zero-width/bidi dressing cannot split an identity or
// method, inject a detail line, or split a template.
func TestWave12AEAggregationDressing(t *testing.T) {
	body := `<style>@import "/x.css";</style>`
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice\u200b", Method: "PO\u200bST", Status: 200,
			URL:          "https://app.example.test/pa\u200bge\u202e/home",
			ResponseBody: body},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:          "https://app.example.test/page/home",
			ResponseBody: body},
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		entries[0].Method != "POST" ||
		entries[0].Template != "/page/home" ||
		!reflect.DeepEqual(entries[0].Identities, []string{"alice"}) {
		t.Fatalf("entries = %+v, want one POST/alice /page/home x2", entries)
	}
	if strings.ContainsAny(entries[0].Detail(), "\u200b\u202e\u2028") {
		t.Fatalf("detail carries dressing: %q", entries[0].Detail())
	}
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "alice\u2028FAKE", Method: "GET", Status: 200,
			URL: "https://app.example.test/p%0aFAKE/home", ResponseBody: body},
	})
	if strings.Contains(entries[0].Detail(), "\u2028") ||
		strings.Contains(entries[0].Template, "\n") ||
		strings.Contains(entries[0].Template, "FAKE") ||
		entries[0].Template != "/{redacted}/home" {
		t.Fatalf("entry injects: %+v detail %q", entries[0], entries[0].Detail())
	}
}

// Huge unicode/escape bodies stay bounded and
// deterministic.
func TestWave12AEBoundedDeterministic(t *testing.T) {
	body := strings.Repeat("<script>\u212a</script>", 3000) +
		`<style>` + strings.Repeat(`a{content:"\@import http://x"}`, 3000) +
		`</style>`
	start := time.Now()
	entries := wave12Entries("https://app.example.test/home", "", body)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("huge body took %v (quadratic scan?)", elapsed)
	}
	if len(entries) != 0 {
		t.Fatalf("huge entries = %+v, want none", entries)
	}
	exchanges := []models.Exchange{
		page("https://app.example.test/b",
			`<style>@import "http://cdn.example.test/x.css";</style>`),
		page("https://app.example.test/a",
			`<style>@import "/x.css";</style>`),
	}
	if first, second := Analyze(exchanges), Analyze(exchanges); !reflect.DeepEqual(first, second) {
		t.Fatalf("non-deterministic:\n%+v\n%+v", first, second)
	}
}
