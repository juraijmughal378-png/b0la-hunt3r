package clipboardguard

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func w56Analyze(body string) []Entry {
	return Analyze([]models.Exchange{page("https://app.example.test/x", body)})
}

// Wave56: shapes quoted in raw-text/RCDATA/inert containers,
// lookalike handler attributes, close-tag attributes, regex
// literals after keywords and HTML-like/hashbang comments
// never execute; the same shape after the container does.
func TestWave56NonExecutableShapesQuiet(t *testing.T) {
	quiet := []string{
		`<textarea><script>navigator.clipboard.writeText(document.cookie)</script></textarea>`,
		`<title>navigator.clipboard.readText()</title>`,
		`<style>/* navigator.clipboard.readText() */</style>`,
		`<template><script>navigator.clipboard.readText()</script><button onclick="navigator.clipboard.readText()">x</button></template>`,
		`<template><template><script>navigator.clipboard.readText()</script></template></template>`,
		`<noscript><script>navigator.clipboard.readText()</script></noscript>`,
		`<xmp><script>navigator.clipboard.readText()</script></xmp>`,
		`<iframe><script>navigator.clipboard.readText()</script></iframe>`,
		`<plaintext><script>navigator.clipboard.readText()</script>`,
		`<![CDATA[<script>navigator.clipboard.readText()</script>]]>`,
		`<div onbanana="navigator.clipboard.readText()" once="navigator.clipboard.readText()">x</div>`,
		`<div>x</div onclick="navigator.clipboard.readText()">`,
		`<a href="https://app.example.test/?q=navigator.clipboard.readText()">x</a>`,
		`<iframe sandbox srcdoc="<script>navigator.clipboard.readText()</script>"></iframe>`,
		`<script>function f(){ return /navigator.clipboard.readText()/; }</script>`,
		`<script>var t = typeof /navigator.clipboard.readText()/;</script>`,
		"<!-- navigator.clipboard.readText()\nnavigator.clipboard.readText();",
		"navigator.clipboard.readText();\n--> navigator.clipboard.writeText(document.cookie)\n",
	}
	for _, body := range quiet {
		// The HTML-like comment cases are bare JS bodies;
		// the first line is a comment, but a following
		// real call in the same body must still count, so
		// they are checked separately below.
		if strings.Contains(body, "<!-- navigator") || strings.Contains(body, "--> navigator") {
			continue
		}
		if entries := w56Analyze(body); len(entries) != 0 {
			t.Fatalf("quiet %q: entries = %+v, want none", body, entries)
		}
	}
	// Hashbang and HTML-like comments hide only their line.
	entries := w56Analyze("#!x navigator.clipboard.readText()\nnavigator.clipboard.readText();")
	if len(entries) != 1 || entries[0].Hits != 1 || entries[0].Verdict != VerdictRead {
		t.Fatalf("hashbang entries = %+v", entries)
	}
	entries = w56Analyze("<!-- navigator.clipboard.readText()\nnavigator.clipboard.readText();")
	if len(entries) != 1 || entries[0].Hits != 1 {
		t.Fatalf("html-comment entries = %+v", entries)
	}
	entries = w56Analyze("navigator.clipboard.readText();\n--> navigator.clipboard.writeText(document.cookie)\n")
	if len(entries) != 1 || entries[0].Verdict != VerdictRead || entries[0].Hits != 1 {
		t.Fatalf("html-close-comment entries = %+v", entries)
	}
	// Real shapes after an inert container, on its opening
	// tag handler, in a javascript: URL, in an unsandboxed
	// srcdoc, and on a script element's handler do run.
	loud := []string{
		`<textarea>quoted</textarea><script>navigator.clipboard.writeText(document.cookie)</script>`,
		`<textarea onclick="navigator.clipboard.writeText(document.cookie)">quoted</textarea>`,
		`<a href="javascript:navigator.clipboard.writeText(document.cookie)">x</a>`,
		`<iframe srcdoc="<script>navigator.clipboard.writeText(document.cookie)</script>"></iframe>`,
		`<script src="/x.js" onclick="navigator.clipboard.writeText(document.cookie)"></script>`,
	}
	for _, body := range loud {
		entries := w56Analyze(body)
		if len(entries) != 1 || entries[0].Verdict != VerdictWriteSensitiveSource || !entries[0].Loud {
			t.Fatalf("loud %q: entries = %+v", body, entries)
		}
	}
}

// Wave56: global-object qualifiers, bracket/concat/escape
// spellings and a cookie-sourced clipboard.write count;
// glued lookalikes stay inert.
func TestWave56QualifiedBracketConcatEscapeCount(t *testing.T) {
	body := `<script>` +
		`globalThis.navigator.clipboard.readText();` +
		`self.navigator.clipboard.read();` +
		`window.navigator.clipboard.writeText(globalThis.document.cookie);` +
		`navigator['clip' + 'board']['write' + 'Text'](document['coo' + 'kie']);` +
		`navigator?.['clipboard']?.readText();` +
		"navig\\u0061tor.clipboard.readText();" +
		`navigator.clipboard.write([new ClipboardItem({'text/plain': document.cookie})]);` +
		`document.execCommand('co' + 'py');` +
		`document['exec' + 'Command']("copy");` +
		`</script>`
	entries := w56Analyze(body)
	by := verdicts(entries)
	if e := by[VerdictWriteSensitiveSource]; !e.Loud || e.Hits != 3 {
		t.Fatalf("loud = %+v, entries = %+v", e, entries)
	}
	if e := by[VerdictRead]; e.Hits != 4 {
		t.Fatalf("read = %+v, entries = %+v", e, entries)
	}
	if e := by[VerdictExecCommandCopy]; e.Hits != 2 {
		t.Fatalf("exec = %+v, entries = %+v", e, entries)
	}
	// A nested call directly after '(' counts too; the
	// boundary character must not be consumed by the
	// outer match.
	entries = w56Analyze(`<script>navigator.clipboard.writeText(navigator.clipboard.writeText(document.cookie))</script>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictWriteSensitiveSource || entries[0].Hits != 2 {
		t.Fatalf("nested entries = %+v", entries)
	}
	quiet := []string{
		`<script>foo.navigator.clipboard.readText();</script>`,
		`<script>x.globalThis.navigator.clipboard.readText();</script>`,
		`<script>mywindow.navigator.clipboard.readText(); windowx.navigator.clipboard.readText();</script>`,
		`<script>navigator.clipboard.readText2(); navigator.clipboardx.readText();</script>`,
		`<script>navigator.clipboard.writeText(foo.document.cookie);</script>`,
		`<script>document.execCommand('copycat'); document.execCommand('co' + 'pyx');</script>`,
		`<script>typeof navigator.clipboard.readText === 'function';</script>`,
	}
	for _, body := range quiet {
		entries := w56Analyze(body)
		for _, e := range entries {
			if e.Loud {
				t.Fatalf("lookalike %q loud: %+v", body, entries)
			}
		}
		if strings.Contains(body, "writeText(foo") {
			// Plain write inventory is fine; only the
			// cookie source must not be blamed.
			if len(entries) != 1 || entries[0].Verdict != VerdictWrite {
				t.Fatalf("lookalike %q: entries = %+v", body, entries)
			}
			continue
		}
		if len(entries) != 0 {
			t.Fatalf("lookalike %q: entries = %+v, want none", body, entries)
		}
	}
}

// Wave56: padded identities/methods and control-char path
// segments aggregate together, Detail cannot be injected
// with extra lines, and secret values never reach output.
func TestWave56AggregationDetailInjectionAndSecrets(t *testing.T) {
	const secret = "SECRETTOKENVALUE1234567890"
	body := `navigator.clipboard.writeText(document.cookie + "` + secret + `");`
	entries := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " get\n", Status: 200,
			URL: "https://app.example.test/a%01b?token=" + secret, ResponseBody: body},
		{IdentityLabel: "\u00a0alice\u00a0", Method: "GET", Status: 201,
			URL: "https://app.example.test/ab", ResponseBody: body},
		{IdentityLabel: "alice\u200b", Method: "G ET", Status: 200,
			URL: "https://app.example.test/ab", ResponseBody: body},
		{IdentityLabel: "bob\r\nFAKE LINE", Method: "GET", Status: 200,
			URL: "https://app.example.test/reset/" + secret + "/done", ResponseBody: body},
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	var main Entry
	for _, e := range entries {
		if e.Template == "/ab" {
			main = e
		}
		if strings.ContainsAny(e.Detail(), "\n\r\x01") {
			t.Fatalf("detail injection: %q", e.Detail())
		}
		if strings.Contains(fmt.Sprintf("%+v %s", e, e.Detail()), secret) {
			t.Fatalf("secret leaked: %+v %q", e, e.Detail())
		}
	}
	if main.Hits != 3 || main.Method != "GET" ||
		!reflect.DeepEqual(main.Identities, []string{"alice"}) {
		t.Fatalf("aggregated entry = %+v", main)
	}
}

// Wave56: output is deterministic across input order and
// repeated runs (handler attribute order included).
func TestWave56Determinism(t *testing.T) {
	exchanges := []models.Exchange{
		page("https://app.example.test/zeta",
			`<button onclick="navigator.clipboard.readText()" onfocus="navigator.clipboard.writeText(text)">x</button>`),
		page("https://app.example.test/alpha",
			`<script>navigator.clipboard.writeText(document.cookie); navigator.clipboard.read();</script>`),
		{IdentityLabel: "bob", Method: "POST", Status: 201,
			URL: "https://app.example.test/alpha", ResponseBody: `document.execCommand("copy");`},
	}
	first := Analyze(exchanges)
	reversed := []models.Exchange{exchanges[2], exchanges[1], exchanges[0]}
	for i := 0; i < 20; i++ {
		if got := Analyze(exchanges); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, got, first)
		}
		if got := Analyze(reversed); !reflect.DeepEqual(got, first) {
			t.Fatalf("reversed differs:\n%+v\n%+v", got, first)
		}
	}
}

// Wave56: malformed/huge inputs stay bounded — many
// unterminated writeText calls and deep template nesting
// must not turn quadratic or hang, and a large benign body
// with no clipboard keyword is skipped by the prefilter.
func TestWave56HugeMalformedBounded(t *testing.T) {
	start := time.Now()
	body := "<script>" + strings.Repeat("navigator.clipboard.writeText(", 6000) + "</script>"
	entries := w56Analyze(body)
	if e := verdicts(entries)[VerdictWrite]; e.Hits != 6000 {
		t.Fatalf("unterminated entries = %+v", entries)
	}
	deep := "<script>var s = " + strings.Repeat("`${", 3000) +
		"navigator.clipboard.readText()" + strings.Repeat("}`", 3000) + ";</script>"
	_ = w56Analyze(deep) // must terminate; verdict may vary
	// A single huge identifier and repeated unterminated
	// unicode escapes must not rescan quadratically.
	_ = w56Analyze("<script>var " + strings.Repeat("x", 200000) +
		"; navigator.clipboard.readText();</script>")
	_ = w56Analyze("<script>" + strings.Repeat(`\u{`, 20000) +
		" navigator.clipboard.readText();</script>")
	benign := "<script>" + strings.Repeat("var x = 'hello world'; ", 8000) + "</script>"
	if entries := w56Analyze(benign); len(entries) != 0 {
		t.Fatalf("benign entries = %+v", entries)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("bounded scan took %v", elapsed)
	}
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("nil entries = %+v", entries)
	}
}
