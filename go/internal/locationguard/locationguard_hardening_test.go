package locationguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 6 (2026-12-16): adversarial FP/TP/boundary/
// unicode/huge shapes, confirmed failing first where noted.

// The navigation object spellings scripts actually use:
// self/top/parent/globalThis prefixes and bracket notation
// navigate exactly like bare location; $-prefixed and
// optional-chained lookalikes are different objects.
func TestHardeningNavigationObjectSpellings(t *testing.T) {
	for _, body := range []string{
		`self.location.href = "javascript:alert(1)"`,
		`top.location = "javascript:alert(1)"`,
		`parent.location.assign("javascript:alert(1)")`,
		`globalThis.location.replace("javascript:alert(1)")`,
		`location["href"] = "javascript:alert(1)"`,
		`window["location"].assign("javascript:alert(1)")`,
		`location['assign']("javascript:alert(1)")`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/x", body),
		})
		if _, ok := verdicts(entries)[VerdictScriptScheme]; !ok {
			t.Errorf("body %q entries = %+v, want script-scheme", body, entries)
		}
	}
	for _, body := range []string{
		`$location.href = "javascript:alert(1)"`,
		`foo?.location.href = "javascript:alert(1)"`,
		`foo.location.href = "javascript:alert(1)"`,
		`Location.href = "javascript:alert(1)"`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/x", body),
		})
		if len(entries) != 0 {
			t.Errorf("body %q entries = %+v, want none", body, entries)
		}
	}
}

// JS string escapes are the literal value: \u and \x
// spellings of javascript: execute as javascript:, and an
// escaped identifier is the same identifier.
func TestHardeningLiteralAndIdentifierEscapes(t *testing.T) {
	for _, body := range []string{
		`location.href = "\u006aavascript:alert(1)"`,
		`location.href = "\x6aavascript:alert(1)"`,
		`location.href = "javascript\u003aalert(1)"`,
		"locatio\\u006e.href = \"javascript:alert(1)\"",
		`location.assign("\u006aavascript:alert(1)")`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/x", body),
		})
		if _, ok := verdicts(entries)[VerdictScriptScheme]; !ok {
			t.Errorf("body %q entries = %+v, want script-scheme", body, entries)
		}
	}
}

// URL cleanup a browser applies: backslash authority
// spellings are cross-origin, leading C0 controls are
// stripped before the scheme, NBSP is not stripped, and
// default ports fold with leading zeros.
func TestHardeningTargetURLCleanup(t *testing.T) {
	cases := []struct {
		literal string
		want    string
	}{
		{`https:\\\\partner.example.net/x`, VerdictCrossOrigin},
		{`\\\\partner.example.net/x`, VerdictCrossOrigin},
		{`/\\partner.example.net/x`, VerdictCrossOrigin},
		{"\x01javascript:alert(1)", VerdictScriptScheme},
		{"\u00a0https://partner.example.net/x", VerdictSameOrigin},
		{"https://app.example.test:0443/x", VerdictSameOrigin},
		{"https://app.example.test:443/x", VerdictSameOrigin},
		{"https://app.example.test:8443/x", VerdictCrossOrigin},
	}
	for _, tc := range cases {
		body := `location.href = "` + tc.literal + `"`
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/x", body),
		})
		if _, ok := verdicts(entries)[tc.want]; !ok {
			t.Errorf("literal %q entries = %+v, want %s", tc.literal, entries, tc.want)
		}
	}
}

// Comments between tokens do not stop navigation, a huge
// body aggregates without echoing the target, and a
// comparison is still not an assignment.
func TestHardeningCommentsHugeAndComparison(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/x",
			`location /*c*/ . /*c*/ assign /*c*/ ("javascript:alert(1)")`),
	})
	if _, ok := verdicts(entries)[VerdictScriptScheme]; !ok {
		t.Fatalf("comment-separated call entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/x",
			`if (location.href === "javascript:alert(1)") {}`),
	})
	if len(entries) != 0 {
		t.Fatalf("comparison entries = %+v, want none", entries)
	}
	huge := strings.Repeat(`location.href = "/next";`, 5000)
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/x", huge),
	})
	e, ok := verdicts(entries)[VerdictSameOrigin]
	if !ok || e.Hits != 5000 {
		t.Fatalf("huge body entries = %+v", entries)
	}
	if strings.Contains(e.Detail(), "/next") {
		t.Fatalf("detail echoes target: %s", e.Detail())
	}
}

// Helper branches: brace-form and invalid unicode escapes,
// line comments, unterminated block comments/strings, and
// single-backslash relative targets.
func TestHardeningHelperBranches(t *testing.T) {
	if r, n, ok := decodeUnicodeEscape(`\u{6a}`); !ok || r != 'j' || n != 6 {
		t.Fatalf("brace escape = %q %d %v", r, n, ok)
	}
	for _, bad := range []string{`\u00zz`, `\u{}`, `\u{110000}`, `\u{zz}`, "x"} {
		if _, _, ok := decodeUnicodeEscape(bad); ok {
			t.Errorf("decodeUnicodeEscape(%q) ok, want false", bad)
		}
	}
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/x",
			"// location.href = \"javascript:commented\"\n"+
				`location.href = "javascript:real"`),
		page("https://app.example.test/y",
			`location.href = "\u{6a}avascript:brace"`),
		page("https://app.example.test/z",
			`location.href = "\next"`),
	})
	by := verdicts(entries)
	scriptHits := 0
	for _, e := range entries {
		if e.Verdict == VerdictScriptScheme {
			scriptHits += e.Hits
		}
	}
	if scriptHits != 2 {
		t.Fatalf("entries = %+v, want 2 script-scheme hits", entries)
	}
	if _, ok := by[VerdictSameOrigin]; !ok {
		t.Fatalf("single-backslash relative entries = %+v", entries)
	}
	// Unterminated comment/string must not hang or invent.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/x", `/* never ends location.href="javascript:x"`),
		page("https://app.example.test/x", "location.href = 'unterminated"),
	})
	if len(entries) != 0 {
		t.Fatalf("unterminated entries = %+v, want none", entries)
	}
}
