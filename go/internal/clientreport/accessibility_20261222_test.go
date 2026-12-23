package clientreport

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Accessibility / i18n audit locks (2026-12-22, see
// docs/report-accessibility.md). Contrast is computed
// from the actual CSS variables, not asserted from a
// comment, so a palette edit that drops below WCAG AA
// fails here.

func a11yReport(t *testing.T) string {
	t.Helper()
	r, err := Build(Input{
		Title:  "Assessment <script>alert(1)</script>",
		Client: "کلائنٹ", // RTL dynamic value in English chrome
		Packs:  []proofcontract.Pack{bolaPack(), bflaPack()},
		Matrix: matrixRows(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return HTML(r)
}

func TestHTMLAccessibilityStructure(t *testing.T) {
	out := a11yReport(t)
	for _, want := range []string{
		`<html lang="en">`, `<meta charset="utf-8">`,
		`<a class="skip-link" href="#main">`,
		`<main id="main" tabindex="-1">`,
		`aria-label="Comparison matrix for finding F1"`,
		`aria-label="Comparison matrix for finding F2"`,
		`<caption>Comparison matrix for finding F1</caption>`,
		`<span aria-hidden="true">⚠</span> Cleanup not verified`,
		"a { color: var(--accent); }",
		":focus-visible { outline: 3px solid var(--accent);",
		"unicode-bidi: plaintext",
		"text-align: start",
		"@media (forced-colors: active)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(out, "<script>alert") || !strings.Contains(out, "&lt;script&gt;") {
		t.Error("dynamic title not HTML-escaped")
	}
	// No duplicate region labels.
	labels := regexp.MustCompile(`aria-label="([^"]+)"`).FindAllStringSubmatch(out, -1)
	seen := map[string]bool{}
	for _, m := range labels {
		if seen[m[1]] {
			t.Errorf("duplicate aria-label %q", m[1])
		}
		seen[m[1]] = true
	}
	// Every th carries scope (col headers plus row
	// headers, wave 1D); every table a caption.
	n := strings.Count(out, "<th ") + strings.Count(out, "<th>")
	scoped := strings.Count(out, `<th scope="col">`) + strings.Count(out, `<th scope="row">`)
	if n != scoped {
		t.Errorf("%d th but %d with scope=col/row", n, scoped)
	}
	if strings.Count(out, `<th scope="row">`) == 0 {
		t.Error("no row headers rendered")
	}
	if n, caps := strings.Count(out, "<table>"), strings.Count(out, "<caption>"); n != caps {
		t.Errorf("%d tables but %d captions", n, caps)
	}
	// Heading order: one h1, levels never skip upward.
	levels := regexp.MustCompile(`<h([1-6])[ >]`).FindAllStringSubmatch(out, -1)
	prev, h1 := 0, 0
	for _, m := range levels {
		lvl, _ := strconv.Atoi(m[1])
		if lvl == 1 {
			h1++
		}
		if prev != 0 && lvl > prev+1 {
			t.Errorf("heading level skips h%d -> h%d", prev, lvl)
		}
		prev = lvl
	}
	if h1 != 1 || len(levels) == 0 || levels[0][1] != "1" {
		t.Errorf("want exactly one leading h1, got h1=%d first=%v", h1, levels)
	}
	// No dynamic value in an attribute context: the only
	// href is the static skip link.
	if n := strings.Count(out, "href="); n != 1 {
		t.Errorf("href count = %d, want only the skip link", n)
	}
}

func cssVars(block string) map[string]string {
	vars := map[string]string{}
	for _, m := range regexp.MustCompile(`--([\w-]+):\s*(#[0-9a-fA-F]{6})`).FindAllStringSubmatch(block, -1) {
		vars[m[1]] = m[2]
	}
	return vars
}

func contrastRatio(a, b string) float64 {
	lum := func(hex string) float64 {
		var c [3]float64
		for i := 0; i < 3; i++ {
			v, _ := strconv.ParseInt(hex[1+2*i:3+2*i], 16, 0)
			x := float64(v) / 255
			if x <= 0.03928 {
				c[i] = x / 12.92
			} else {
				c[i] = math.Pow((x+0.055)/1.055, 2.4)
			}
		}
		return 0.2126*c[0] + 0.7152*c[1] + 0.0722*c[2]
	}
	hi, lo := lum(a), lum(b)
	if hi < lo {
		hi, lo = lo, hi
	}
	return (hi + 0.05) / (lo + 0.05)
}

func TestHTMLCSSContrastWCAGAA(t *testing.T) {
	// Split the stylesheet into light / dark / print
	// variable blocks by their media markers.
	darkAt := strings.Index(htmlCSS, "@media (prefers-color-scheme: dark)")
	printAt := strings.Index(htmlCSS, "@media print")
	if darkAt < 0 || printAt < 0 {
		t.Fatal("dark/print blocks missing")
	}
	palettes := map[string]map[string]string{
		"light": cssVars(htmlCSS[:darkAt]),
		"dark":  cssVars(htmlCSS[darkAt:printAt]),
		"print": cssVars(htmlCSS[printAt:]),
	}
	// Print must reset every variable a dark-scheme
	// reader would otherwise carry onto white paper.
	for name := range palettes["dark"] {
		if _, ok := palettes["print"][name]; !ok {
			t.Errorf("print palette does not reset --%s", name)
		}
	}
	textPairs := [][2]string{
		{"fg", "bg"}, {"muted", "bg"}, {"fg", "surface"},
		{"fg", "warning-bg"}, {"accent", "bg"}, {"accent", "surface"},
	}
	for scheme, vars := range palettes {
		for _, pair := range textPairs {
			fg, bg := vars[pair[0]], vars[pair[1]]
			if fg == "" || bg == "" {
				t.Errorf("%s: missing --%s/--%s", scheme, pair[0], pair[1])
				continue
			}
			if ratio := contrastRatio(fg, bg); ratio < 4.5 {
				t.Errorf("%s %s on %s = %.2f:1, want >= 4.5 (WCAG AA text)",
					scheme, pair[0], pair[1], ratio)
			}
		}
		if ratio := contrastRatio(vars["warning-border"], vars["warning-bg"]); ratio < 3 {
			t.Errorf("%s warning-border on warning-bg = %.2f:1, want >= 3 (non-text)",
				scheme, ratio)
		}
	}
}
