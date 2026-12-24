package clipboardguard

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Wave44 reviewer second pass: template-interpolated
// member names, parenthesised receivers, .call/.apply/
// .bind indirection and snippet-local aliases are the
// same clipboard shapes to a browser.
func TestWave44TemplateParenCallForms(t *testing.T) {
	loud := []string{
		"navigator[`clip${'board'}`].writeText(document.cookie)",
		"(navigator.clipboard).writeText(document.cookie)",
		"((window.navigator).clipboard).writeText(document.cookie)",
		"(navigator.clipboard.writeText)(document.cookie)",
		"navigator.clipboard.writeText((document).cookie)",
		"navigator.clipboard.writeText.call(navigator.clipboard, document.cookie)",
		"navigator.clipboard.writeText.apply(navigator.clipboard, [document.cookie])",
		"navigator.clipboard.writeText.bind(navigator.clipboard)(document.cookie)",
		"navigator.clipboard.write.call(navigator.clipboard, [new ClipboardItem({'text/plain': document.cookie})])",
	}
	for _, code := range loud {
		entries := w56Analyze("<script>" + code + "</script>")
		if len(entries) != 1 || entries[0].Verdict != VerdictWriteSensitiveSource ||
			!entries[0].Loud || entries[0].Hits != 1 {
			t.Errorf("loud %q: entries = %+v", code, entries)
		}
	}
	reads := []string{
		"((navigator).clipboard).readText()",
		"navigator.clipboard.readText.call(navigator.clipboard)",
		"navigator.clipboard.read.bind(navigator.clipboard)()",
	}
	for _, code := range reads {
		entries := w56Analyze("<script>" + code + "</script>")
		if len(entries) != 1 || entries[0].Verdict != VerdictRead || entries[0].Hits != 1 {
			t.Errorf("read %q: entries = %+v", code, entries)
		}
	}
	execs := []string{
		"document.execCommand(`co${'py'}`)",
		"document.execCommand(...['copy'])",
		"document.execCommand(('copy'))",
		"document.execCommand.call(document, 'copy')",
		"document.execCommand.apply(document, ['copy'])",
		"document.execCommand.bind(document)('copy')",
		"(document).execCommand('copy')",
	}
	for _, code := range execs {
		entries := w56Analyze("<script>" + code + "</script>")
		if len(entries) != 1 || entries[0].Verdict != VerdictExecCommandCopy ||
			entries[0].Hits != 1 {
			t.Errorf("exec %q: entries = %+v", code, entries)
		}
	}
	// document.URL / documentURI carry the same
	// token-bearing URL as location: quiet
	// location-source inventory, never loud.
	for _, code := range []string{
		"navigator.clipboard.writeText(document.URL)",
		"navigator.clipboard.writeText(document.documentURI)",
	} {
		entries := w56Analyze("<script>" + code + "</script>")
		if len(entries) != 1 || entries[0].Verdict != VerdictWrite || entries[0].Loud ||
			len(entries[0].Shapes) != 1 ||
			entries[0].Shapes[0] != "clipboard:writeText:location-source" {
			t.Errorf("url-source %q: entries = %+v", code, entries)
		}
	}
}

func TestWave44Aliases(t *testing.T) {
	loud := []string{
		"const cb = navigator.clipboard; cb.writeText(document.cookie)",
		"const {clipboard: cb} = window.navigator; cb.writeText(document.cookie)",
		"const nav = navigator; nav.clipboard.writeText(document.cookie)",
		"const w = navigator.clipboard.writeText.bind(navigator.clipboard); w(document.cookie)",
		"const w = navigator.clipboard.writeText; w.call(navigator.clipboard, document.cookie)",
		"const c = document.cookie; navigator.clipboard.writeText(c)",
		"const {cookie} = document; navigator.clipboard.writeText(cookie)",
		"const {cookie: ck} = window.document; navigator.clipboard.writeText('x' + ck)",
		"const cb = navigator.clipboard; const c = document.cookie; cb.writeText(c)",
	}
	for _, code := range loud {
		entries := w56Analyze("<script>" + code + "</script>")
		if len(entries) != 1 || entries[0].Verdict != VerdictWriteSensitiveSource ||
			entries[0].Hits != 1 {
			t.Errorf("alias loud %q: entries = %+v", code, entries)
		}
	}
	entries := w56Analyze("<script>const {clipboard} = navigator; clipboard.readText();</script>")
	if len(entries) != 1 || entries[0].Verdict != VerdictRead || entries[0].Hits != 1 {
		t.Errorf("destructured read: entries = %+v", entries)
	}
	// A location value bound to a variable stays the
	// quiet location-source shape.
	entries = w56Analyze("<script>const u = location.href; navigator.clipboard.writeText(u);</script>")
	if len(entries) != 1 || entries[0].Verdict != VerdictWrite || entries[0].Loud ||
		len(entries[0].Shapes) != 1 ||
		entries[0].Shapes[0] != "clipboard:writeText:location-source" {
		t.Errorf("location alias: entries = %+v", entries)
	}
	// Direct and alias forms aggregate into one entry.
	entries = w56Analyze("<script>navigator.clipboard.writeText(document.cookie);" +
		"const cb = navigator.clipboard; cb.writeText(document.cookie);</script>")
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Errorf("aggregation: entries = %+v", entries)
	}
}

// Wave44 negatives: lookalikes and bindings that do not
// run the clipboard API stay inert (or quiet-only).
func TestWave44LookalikesInert(t *testing.T) {
	none := []string{
		// Property of foo's result, not of navigator.
		"foo(navigator).clipboard.writeText(document.cookie)",
		// Unbound method call throws in browsers.
		"const w = navigator.clipboard.writeText; w(document.cookie)",
		"x.cb = navigator.clipboard; x.cb.writeText(document.cookie)",
		"const cb = foo.clipboard; cb.writeText(document.cookie)",
		"navigator.clipboard.writeText.call2(navigator.clipboard, document.cookie)",
		"navigator.clipboard.readText.bindx(navigator.clipboard)()",
		"document.execCommand.call(document, 'paste')",
		"document.execCommand(...['paste'])",
	}
	for _, code := range none {
		if entries := w56Analyze("<script>" + code + "</script>"); len(entries) != 0 {
			t.Errorf("lookalike %q: entries = %+v, want none", code, entries)
		}
	}
	quietOnly := []string{
		// Member of the cookie string, not the string.
		"const n = document.cookie.length; navigator.clipboard.writeText(n)",
		// Object key / assignment target, not a read.
		"const c = document.cookie; navigator.clipboard.writeText({c: 1})",
		"const c = document.cookie; navigator.clipboard.writeText(c = 'x')",
	}
	for _, code := range quietOnly {
		entries := w56Analyze("<script>" + code + "</script>")
		if len(entries) != 1 || entries[0].Verdict != VerdictWrite || entries[0].Loud {
			t.Errorf("quiet-only %q: entries = %+v", code, entries)
		}
	}
	// Pathological parenthesis nesting stays bounded
	// (strip passes are capped); verdict may vary.
	start := time.Now()
	deep := "<script>" + strings.Repeat("(", 5000) + "navigator.clipboard" +
		strings.Repeat(")", 5000) + ".writeText(document.cookie)</script>"
	_ = w56Analyze(deep)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("deep parens took %v", elapsed)
	}
}

// Wave44: thousands of alias bindings stay bounded
// (tracked aliases are capped per kind).
func TestWave44ManyAliasesBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("<script>const cb0 = navigator.clipboard; cb0.readText();")
	for i := 1; i < 3000; i++ {
		fmt.Fprintf(&b, "const cb%d = navigator.clipboard;", i)
	}
	b.WriteString("</script>")
	start := time.Now()
	entries := w56Analyze(b.String())
	if len(entries) != 1 || entries[0].Verdict != VerdictRead || entries[0].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("many aliases took %v", elapsed)
	}
}
