package contenttypeguard

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 15 AO: a tag name needs a real delimiter after it.
// <html:foo>, <html=...> and <svg:svg> are not the HTML /
// SVG elements a browser would sniff (the name runs on).
func TestWave15AOTagNameDelimiter(t *testing.T) {
	for _, body := range []string{
		`<html:foo>hi</html:foo>`, `<html=1>hi</html>`,
		`<svg:svg></svg:svg>`, `<a:b>hi</a:b>`, `<form.x>hi</form.x>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", body, "text/plain; charset=utf-8"),
		})
		if _, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; ok {
			t.Errorf("body %q flagged HTML/SVG: %+v", body, entries)
		}
	}
	for _, body := range []string{`<html>hi</html>`, `<html/>`, `<svg>`, "<form\t>"} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", body, "text/plain; charset=utf-8"),
		})
		if _, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; !ok {
			t.Errorf("body %q not flagged: %+v", body, entries)
		}
	}
}

// Wave 15 AO: UTF-16 JSON/text without a BOM (the <\0
// pattern generalised) shapes as its text, so serving it
// as text/html is loud; UTF-16 binary magic is untouched.
func TestWave15AOUTF16NoBOMShapes(t *testing.T) {
	le := func(s string) string {
		var b strings.Builder
		for _, r := range s {
			b.WriteByte(byte(r))
			b.WriteByte(0)
		}
		return b.String()
	}
	be := func(s string) string {
		var b strings.Builder
		for _, r := range s {
			b.WriteByte(0)
			b.WriteByte(byte(r))
		}
		return b.String()
	}
	for _, body := range []string{le(`{"ok":true}`), be(`{"ok":true}`), le("plain words")} {
		entries := Analyze([]models.Exchange{
			page("https://api.example.test/a", body, "text/html; charset=utf-8"),
		})
		if e, ok := verdicts(entries)[VerdictNonHTMLBodyHTMLType]; !ok || !e.Loud {
			t.Errorf("utf16 body %q: %+v, want loud non-html-as-html", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page("https://api.example.test/a", le(`{"ok":true}`), "application/json"),
		page("https://app.example.test/a", "\x89PNG\r\n\x1a\nrest", "image/png"),
	})
	if e := verdicts(entries)[VerdictTypeMatchesBody]; e.Hits != 2 {
		t.Fatalf("utf16 json / png match: %+v", entries)
	}
}

// Wave 15 AO: many leading comments plus a long trailing
// space run cannot make sniffing quadratic (leading trim
// must not rescan the tail per comment).
func TestWave15AOManyCommentsTrailingSpaceBounded(t *testing.T) {
	body := strings.Repeat("<!--x-->", 15000) + "<html>hi</html>" +
		strings.Repeat(" ", 120000)
	start := time.Now()
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/u", body, "text/plain; charset=utf-8"),
	})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("comment+trailing sniff took %v (quadratic?)", elapsed)
	}
	if _, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; !ok {
		t.Fatalf("entries = %+v, want loud html", entries)
	}
}

// Wave 15 AO: BOM/zero-width padding around the media
// type does not turn text/html into "other", and the
// legacy JSON/script spellings bucket as their category.
func TestWave15AODeclaredTypePaddingAndAliases(t *testing.T) {
	for _, ct := range []string{
		"\ufefftext/html; charset=utf-8",
		"text/html\u200b; charset=utf-8",
		"\u200btext/html; charset=utf-8",
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/", "<html></html>", ct),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictTypeMatchesBody {
			t.Errorf("ct %q: %+v, want match", ct, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page("https://api.example.test/a", `{"ok":true}`, "text/json; charset=utf-8"),
		page("https://app.example.test/a", "var x = 1;", "application/ecmascript"),
		page("https://app.example.test/a", "var y = 2;", "text/ecmascript; charset=utf-8"),
	})
	if e := verdicts(entries)[VerdictTypeMatchesBody]; e.Hits != 3 {
		t.Fatalf("alias types: %+v", entries)
	}
	if _, ok := verdicts(entries)[VerdictDeclaredMismatch]; ok {
		t.Fatalf("alias mismatch invented: %+v", entries)
	}
}
