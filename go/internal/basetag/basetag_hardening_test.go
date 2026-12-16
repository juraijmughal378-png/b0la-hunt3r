package basetag

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 2 (2026-12-16): adversarial shapes. Every
// behaviour change below was confirmed failing first.

func hardAnalyze(body string) []Entry {
	return Analyze([]models.Exchange{
		page("https://app.example.test/page", body),
	})
}

func TestHardeningInertBaseShapesDoNotFlag(t *testing.T) {
	cases := map[string]string{
		// Commented-out base is not served to the browser.
		"commented": `<!-- <base href="https://evil.example.test/"> --><p>hi</p>`,
		// Unterminated comment swallows the rest.
		"unterminated comment": `<p>hi</p><!-- <base href="https://evil.example.test/">`,
		// data-href is not href.
		"data-href": `<base data-href="https://evil.example.test/">`,
		// href inside a quoted title value is not an attribute.
		"quoted title": `<base title=" href=https://evil.example.test/ ">`,
		// First href attribute wins in HTML parsing; a later
		// duplicate is dropped by the browser.
		"duplicate href same first":  `<base href="/app/" href="https://evil.example.test/">`,
		"duplicate href empty first": `<base href="" href="https://evil.example.test/">`,
		"valueless href first":       `<base href href="https://evil.example.test/">`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			for _, e := range hardAnalyze(body) {
				if e.Loud {
					t.Fatalf("loud entry for inert shape: %+v", e)
				}
			}
		})
	}
	// Commented cross-origin base must not hide a real later one.
	entries := hardAnalyze(`<!-- <base href="/app/"> --><base href="https://evil.example.test/">`)
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginBase {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHardeningRealBaseShapesFlag(t *testing.T) {
	cases := map[string]string{
		// '>' inside a quoted value before href must not end
		// the tag scan early.
		"gt in quoted title": `<base title="a>b" href="https://evil.example.test/">`,
		// Browsers entity-decode attribute values.
		"entity host":    `<base href="https://evil&#46;example.test/">`,
		"entity slashes": `<base href="&#x2f;&#x2f;evil.example.test/">`,
		// Backslashes are slashes in special-scheme URLs.
		"backslash scheme":   `<base href="https:\\evil.example.test/">`,
		"backslash relative": `<base href="\\evil.example.test/">`,
		// Tabs/newlines are stripped from URLs by browsers.
		"tab in scheme": " <base href=\"ht\ttps://evil.example.test/\">",
		"tab in host":   "<base href=\"https://evil.example.\ttest/\">",
		// Solidus before the attribute name still parses.
		"solidus attr": `<base/href="https://evil.example.test/">`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			entries := hardAnalyze(body)
			if e, ok := verdicts(entries)[VerdictCrossOriginBase]; !ok || !e.Loud {
				t.Fatalf("entries = %+v", entries)
			}
		})
	}
}

func TestHardeningDefaultPortIsSameOrigin(t *testing.T) {
	for _, body := range []string{
		`<base href="https://app.example.test:443/app/">`,
		`<base href="https://app.example.test:0443/app/">`,
	} {
		entries := hardAnalyze(body)
		if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginBase || entries[0].Loud {
			t.Fatalf("%s entries = %+v", body, entries)
		}
	}
	// Non-default port stays cross-origin.
	entries := hardAnalyze(`<base href="https://app.example.test:80/app/">`)
	if _, ok := verdicts(entries)[VerdictCrossOriginBase]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
	// http default port: downgrade only, not also cross.
	entries = hardAnalyze(`<base href="http://app.example.test:80/app/">`)
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPBase {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHardeningHugeAndUnicode(t *testing.T) {
	// Huge same-origin href path: still quiet, no leak.
	body := `<base href="https://app.example.test/` + strings.Repeat("a", 100000) + `">`
	entries := hardAnalyze(body)
	if len(entries) != 1 || entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// Unicode homograph host is a different host: loud.
	entries = hardAnalyze("<base href=\"https://\u0430pp.example.test/\">")
	if _, ok := verdicts(entries)[VerdictCrossOriginBase]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
	// Invalid UTF-8 around a real base does not hide it.
	entries = hardAnalyze("\xff\xfe<base href=\"https://evil.example.test/\">")
	if _, ok := verdicts(entries)[VerdictCrossOriginBase]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHardeningPortZeroIsNotDefault(t *testing.T) {
	entries := hardAnalyze(`<base href="https://app.example.test:0/app/">`)
	if _, ok := verdicts(entries)[VerdictCrossOriginBase]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
	if got := normalizeRef("  https://evil.example.test/a\\b?x=\\y "); got != "https://evil.example.test/a/b?x=\\y" {
		t.Fatalf("normalizeRef = %q", got)
	}
}
