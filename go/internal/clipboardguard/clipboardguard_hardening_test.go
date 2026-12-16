package clipboardguard

import (
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hardAnalyze(url, body string) []Entry {
	return Analyze([]models.Exchange{page(url, body)})
}

// Code quoted in comments, strings, prose, a non-JS script
// block, an external script's ignored inline body, or behind
// a lookalike identifier never executes: it must not flag.
func TestHardeningQuotedAndCommentedCodeInert(t *testing.T) {
	bodies := []string{
		`<!-- <script>navigator.clipboard.writeText(document.cookie)</script> -->`,
		`<script>// navigator.clipboard.readText()
/* navigator.clipboard.writeText(document.cookie) */
var s = "navigator.clipboard.writeText(document.cookie)";
var t = 'document.execCommand("copy")';</script>`,
		`<p>navigator.clipboard.writeText(document.cookie)</p>`,
		`<script type="text/plain">navigator.clipboard.readText()</script>`,
		`<script src="/x.js">navigator.clipboard.readText()</script>`,
		`<script>$navigator.clipboard.readText(); navigatorx.clipboard.readText();</script>`,
		`<script>var r = /navigator\.clipboard\.readText\(/;</script>`,
	}
	for _, body := range bodies {
		if entries := hardAnalyze("https://app.example.test/x", body); len(entries) != 0 {
			t.Fatalf("%q: entries = %+v, want none", body, entries)
		}
	}
}

// Bracket member access, optional chaining, unicode-escaped
// identifiers, template-literal execCommand arguments and
// inline event handlers are the same calls to a browser.
func TestHardeningBracketOptionalEscapedForms(t *testing.T) {
	body := `<script>` +
		`navigator['clipboard']['writeText'](document['cookie']);` +
		"navigator.clipboard?.readText();" +
		"navigator?.clipboard.writeText(`x`);" +
		`navigator.clipbo\u0061rd.writeText(location.href);` +
		"document.execCommand(`copy`);" +
		`document.execCommand("COPY");` +
		`</script>` +
		`<button onclick="navigator.clipboard.writeText(document.cookie)">c</button>`
	entries := hardAnalyze("https://app.example.test/x", body)
	by := verdicts(entries)
	loud := by[VerdictWriteSensitiveSource]
	if !loud.Loud || loud.Hits != 2 {
		t.Fatalf("loud = %+v, entries = %+v", loud, entries)
	}
	if by[VerdictRead].Hits != 1 {
		t.Fatalf("read = %+v", by[VerdictRead])
	}
	write := by[VerdictWrite]
	if write.Hits != 2 || len(write.Shapes) != 2 {
		t.Fatalf("write = %+v", write)
	}
	if by[VerdictExecCommandCopy].Hits != 2 {
		t.Fatalf("exec = %+v", by[VerdictExecCommandCopy])
	}
}

// The sensitive source must be inside this call's argument
// list: a semicolon inside a string does not end it, a
// cookie read in the next statement (semicolon or ASI) is
// not blamed, a long argument does not hide the source, and
// the literal text "document.cookie" is not a source.
func TestHardeningWriteTextArgumentWindow(t *testing.T) {
	loud := []string{
		`<script>navigator.clipboard.writeText("a;"+document.cookie)</script>`,
		`<script>navigator.clipboard.writeText("` + strings.Repeat("a", 400) + `"+document.cookie)</script>`,
	}
	for _, body := range loud {
		entries := hardAnalyze("https://app.example.test/x", body)
		if len(entries) != 1 || entries[0].Verdict != VerdictWriteSensitiveSource {
			t.Fatalf("loud %q: entries = %+v", body[:60], entries)
		}
	}
	quiet := []string{
		"<script>navigator.clipboard.writeText(x)\ndocument.cookie;</script>",
		`<script>navigator.clipboard.writeText(x); document.cookie;</script>`,
		`<script>navigator.clipboard.writeText("document.cookie")</script>`,
		`<script>navigator.clipboard.writeText(document.cookieJar)</script>`,
		`<script>navigator.clipboard.writeText(mydocument.cookie)</script>`,
	}
	for _, body := range quiet {
		entries := hardAnalyze("https://app.example.test/x", body)
		if len(entries) != 1 || entries[0].Verdict != VerdictWrite || entries[0].Loud {
			t.Fatalf("quiet %q: entries = %+v", body, entries)
		}
	}
}

// NBSP is JS whitespace between tokens; identifier case is
// significant; a huge body still aggregates exact hits.
func TestHardeningUnicodeBoundaryHuge(t *testing.T) {
	body := "<script>navigator\u00a0.\u00a0clipboard\u00a0.\u00a0readText();</script>"
	entries := hardAnalyze("https://app.example.test/x", body)
	if len(entries) != 1 || entries[0].Verdict != VerdictRead {
		t.Fatalf("nbsp entries = %+v", entries)
	}
	if entries := hardAnalyze("https://app.example.test/x",
		`<script>Navigator.Clipboard.ReadText();</script>`); len(entries) != 0 {
		t.Fatalf("case entries = %+v", entries)
	}
	huge := "<script>" + strings.Repeat("var x=1;", 20000) +
		strings.Repeat("navigator.clipboard.readText();", 50) + "</script>"
	entries = hardAnalyze("https://app.example.test/x", huge)
	if len(entries) != 1 || entries[0].Hits != 50 {
		t.Fatalf("huge entries = %+v", entries)
	}
}

// Template interpolations are real code; regex literals
// and division do not swallow following calls; escape
// spellings decode; unterminated constructs end cleanly.
func TestHardeningLexerEdges(t *testing.T) {
	body := "<script>" +
		"var s = `${navigator.clipboard.readText()}`;" +
		`var r = /a\/b[c/]d/; var q = x / 2;` +
		`navigator.clipboard.writeText('co\x70y');` +
		"document.execCommand('co\\u0070y');" +
		`document.execCommand("copy` + "\n" +
		"navigator.clipboard.readText?.();" +
		"</script>"
	entries := hardAnalyze("https://app.example.test/x", body)
	by := verdicts(entries)
	if by[VerdictRead].Hits != 2 || by[VerdictWrite].Hits != 1 ||
		by[VerdictExecCommandCopy].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, body := range []string{
		`<script>/* unterminated navigator.clipboard.readText()`,
		"<script>var t = `unterminated ${navigator.clipboard.readText()",
		`<!-- unterminated <script>navigator.clipboard.readText()</script>`,
		`<script type="module">navigator.clipboard.readText()</script>`,
	} {
		entries := hardAnalyze("https://app.example.test/x", body)
		_ = entries // must terminate; verdicts vary by shape
	}
	entries = hardAnalyze("https://app.example.test/x",
		`<script type="module">navigator.clipboard.readText()</script>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictRead {
		t.Fatalf("module entries = %+v", entries)
	}
	entries = hardAnalyze("https://app.example.test/x",
		`<button onclick='navigator.clipboard.readText()'>x</button>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictRead {
		t.Fatalf("handler entries = %+v", entries)
	}
}

// Escape soup in literals and concurrent Analyze calls:
// the lexer decodes every escape form without inventing
// calls, and shared regex state is race-free.
func TestHardeningEscapeSoupAndConcurrent(t *testing.T) {
	body := `<script>var a='x\ny\tz\rw\bv\fu\0s';` +
		"var b='line\\\ncontinuation';" +
		`var c="\x41Bé"; var d='it\'s';` +
		"navigator.clipboard.readText();</script>"
	entries := hardAnalyze("https://app.example.test/x", body)
	if len(entries) != 1 || entries[0].Verdict != VerdictRead {
		t.Fatalf("escape soup entries = %+v", entries)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = hardAnalyze("https://app.example.test/x", body)
			}
		}()
	}
	wg.Wait()
}
