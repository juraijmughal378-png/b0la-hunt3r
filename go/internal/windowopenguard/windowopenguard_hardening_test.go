package windowopenguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 6 (2026-12-16): adversarial FP/TP/boundary/
// unicode/huge shapes, confirmed failing first where noted.
// (Comment/string matches are documented as counted and are
// deliberately not re-litigated here.)

// JavaScript identifiers are case-sensitive: WINDOW.open and
// window.Open are not window.open, $-prefixed and
// member-chained lookalikes are other objects, and
// top/parent/globalThis open real windows.
func TestHardeningCallObjectSpellings(t *testing.T) {
	for _, body := range []string{
		`WINDOW.open("https://partner.example.net/x")`,
		`window.Open("https://partner.example.net/x")`,
		`$window.open("https://partner.example.net/x")`,
		`foo.window.open("https://partner.example.net/x")`,
		`foo?.window.open("https://partner.example.net/x")`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/x", body),
		})
		if len(entries) != 0 {
			t.Errorf("body %q entries = %+v, want none", body, entries)
		}
	}
	for _, body := range []string{
		`top.open("https://partner.example.net/x")`,
		`parent.open("https://partner.example.net/x")`,
		`window["open"]("https://partner.example.net/x")`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/x", body),
		})
		if _, ok := verdicts(entries)[VerdictCrossOriginNoNoopener]; !ok {
			t.Errorf("body %q entries = %+v, want cross-origin loud", body, entries)
		}
	}
}

// Literal decoding and URL cleanup: JS escapes are the
// value, tab/LF/CR inside a scheme are stripped by the URL
// parser, backslash authorities are cross-origin, a padded
// "_self " is a named context not the keyword, and default
// ports fold with leading zeros.
func TestHardeningLiteralAndURLCleanup(t *testing.T) {
	cases := []struct {
		body string
		want string
	}{
		{`window.open("\u006aavascript:alert(1)")`, VerdictJavaScriptURL},
		{"window.open(\"java\tscript:alert(1)\")", VerdictJavaScriptURL},
		{"window.open(\"\x01javascript:alert(1)\")", VerdictJavaScriptURL},
		{`window.open("https:\\\\partner.example.net/x")`, VerdictCrossOriginNoNoopener},
		{`window.open("\\\\partner.example.net/x")`, VerdictCrossOriginNoNoopener},
		{`window.open("https://partner.example.net/x", "_self ")`, VerdictCrossOriginNoNoopener},
		{`window.open("https://app.example.test:0443/x")`, VerdictSameOrigin},
		{`window.open("/x", "_SELF")`, VerdictSameWindow},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/x", tc.body),
		})
		if _, ok := verdicts(entries)[tc.want]; !ok {
			t.Errorf("body %q entries = %+v, want %s", tc.body, entries, tc.want)
		}
	}
}

// A concatenated literal is an expression, not a literal:
// its pieces must not be glued into a fake literal value.
// A comment before the first argument does not make the
// URL dynamic.
func TestHardeningArgumentShapes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/x",
			`window.open("java" + "script:alert(1)")`),
	})
	if _, ok := verdicts(entries)[VerdictJavaScriptURL]; ok {
		t.Fatalf("concatenation must not read as javascript literal: %+v", entries)
	}
	if _, ok := verdicts(entries)[VerdictDynamicURL]; !ok {
		t.Fatalf("concatenation entries = %+v, want dynamic", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/x",
			`window.open(/* target */ "https://partner.example.net/x")`),
	})
	if _, ok := verdicts(entries)[VerdictCrossOriginNoNoopener]; !ok {
		t.Fatalf("comment-prefixed argument entries = %+v", entries)
	}
}

// Huge inputs: many unbalanced calls must not make the scan
// quadratic or swallow a later real call, and hosts never
// reach the detail.
func TestHardeningHugeUnbalanced(t *testing.T) {
	body := strings.Repeat("window.open(", 4000) +
		`window.open("https://partner.example.net/x")`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/x", body),
	})
	e, ok := verdicts(entries)[VerdictCrossOriginNoNoopener]
	if !ok {
		t.Fatalf("huge unbalanced entries = %+v", entries)
	}
	if strings.Contains(e.Detail(), "partner.example") {
		t.Fatalf("detail echoes host: %s", e.Detail())
	}
}

// Helper branches: identifier escapes, brace/invalid
// escapes, line-comment arguments, template literals and
// single-backslash relative URLs.
func TestHardeningHelperBranches(t *testing.T) {
	if r, n, ok := decodeUnicodeEscape(`\u{77}`); !ok || r != 'w' || n != 6 {
		t.Fatalf("brace escape = %q %d %v", r, n, ok)
	}
	for _, bad := range []string{`\u00zz`, `\u{}`, `\u{110000}`, `\u{zz}`, "x"} {
		if _, _, ok := decodeUnicodeEscape(bad); ok {
			t.Errorf("decodeUnicodeEscape(%q) ok, want false", bad)
		}
	}
	cases := []struct {
		body string
		want string
	}{
		{`\u0077indow.open("https://partner.example.net/x")`, VerdictCrossOriginNoNoopener},
		{"window.open(// target\n\"https://partner.example.net/x\")", VerdictCrossOriginNoNoopener},
		{"window.open(`https://partner.example.net/x`)", VerdictCrossOriginNoNoopener},
		{`window.open("\next")`, VerdictSameOrigin},
		{`window.open("\x6aavascript:alert(1)")`, VerdictJavaScriptURL},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/x", tc.body),
		})
		if _, ok := verdicts(entries)[tc.want]; !ok {
			t.Errorf("body %q entries = %+v, want %s", tc.body, entries, tc.want)
		}
	}
	if _, ok := literalArg(`"a" + "b"`); ok {
		t.Fatal("concatenation must not be a literal")
	}
	if v, ok := literalArg(" /*c*/ 'a\\'b' /*c*/ "); !ok || v != "a'b" {
		t.Fatalf("literalArg = %q %v", v, ok)
	}
}
