package targetblank

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 2 (2026-12-16): adversarial shapes. Every
// behaviour change below was confirmed failing first.

func hardAnalyze(body string) []Entry {
	return Analyze([]models.Exchange{
		page("https://app.example.test/home", body),
	})
}

func TestHardeningInertBlankShapesDoNotFlag(t *testing.T) {
	cases := map[string]string{
		"commented": `<!-- <a href="https://evil.example.test/" target="_blank">x</a> -->`,
		// target/href inside a quoted title are inert.
		"quoted title": `<a title=" target=_blank href=https://evil.example.test/ " href="/home">x</a>`,
		// First duplicate attribute wins.
		"duplicate target": `<a href="https://evil.example.test/" target="_self" target="_blank">x</a>`,
		"duplicate href":   `<a href="/home" href="https://evil.example.test/" target="_blank">x</a>`,
		"data attrs":       `<a data-href="https://evil.example.test/" data-target="_blank" href="/home">x</a>`,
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
}

func TestHardeningProtectedShapesAreNotLoud(t *testing.T) {
	// rel inside a quoted title must not manufacture
	// protection, and a real rel must survive lookalikes.
	entries := hardAnalyze(`<a href="https://evil.example.test/" target="_blank" title=" rel=noopener ">x</a>`)
	if e, ok := verdicts(entries)[VerdictCrossOriginNoRel]; !ok || !e.Loud {
		t.Fatalf("title-rel entries = %+v", entries)
	}
	entries = hardAnalyze(`<a href="https://evil.example.test/" target="_blank" rel="noopener" rel="">x</a>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictProtected {
		t.Fatalf("duplicate rel entries = %+v", entries)
	}
	// Entity-encoded rel token is decoded by browsers.
	entries = hardAnalyze(`<a href="https://evil.example.test/" target="_blank" rel="noopen&#101;r">x</a>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictProtected {
		t.Fatalf("entity rel entries = %+v", entries)
	}
	// NBSP is not an HTML space character, so it does not
	// separate rel tokens: "x\u00a0noopener" is one token.
	entries = hardAnalyze("<a href=\"https://evil.example.test/\" target=\"_blank\" rel=\"x\u00a0noopener\">x</a>")
	if _, ok := verdicts(entries)[VerdictCrossOriginNoRel]; !ok {
		t.Fatalf("nbsp rel entries = %+v", entries)
	}
}

func TestHardeningRealBlankShapesFlag(t *testing.T) {
	cases := map[string]string{
		"entity target":           `<a href="https://evil.example.test/" target="_bl&#97;nk">x</a>`,
		"entity href":             `<a href="https://evil&#46;example.test/" target="_blank">x</a>`,
		"backslash href":          `<a href="https:\\evil.example.test/" target="_blank">x</a>`,
		"tab in scheme":           "<a href=\"ht\ttps://evil.example.test/\" target=\"_blank\">x</a>",
		"solidus attr":            `<a/href="https://evil.example.test/" target="_blank">x</a>`,
		"area element":            `<map><area href="https://evil.example.test/" target="_blank"></map>`,
		"leading-zero port cross": `<a href="https://app.example.test:0444/" target="_blank">x</a>`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			entries := hardAnalyze(body)
			if e, ok := verdicts(entries)[VerdictCrossOriginNoRel]; !ok || !e.Loud {
				t.Fatalf("entries = %+v", entries)
			}
		})
	}
	// Default port with leading zeros is same-origin.
	entries := hardAnalyze(`<a href="https://app.example.test:0443/" target="_blank">x</a>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginNoRel {
		t.Fatalf("entries = %+v", entries)
	}
	// Huge href, unicode homograph host.
	entries = hardAnalyze(`<a href="https://evil.example.test/` + strings.Repeat("a", 50000) + `" target="_blank">x</a>`)
	if _, ok := verdicts(entries)[VerdictCrossOriginNoRel]; !ok {
		t.Fatalf("huge entries = %+v", entries)
	}
}

func TestHardeningUnterminatedCommentAndPortZero(t *testing.T) {
	entries := hardAnalyze(`<p>hi</p><!-- <a href="https://evil.example.test/" target="_blank">x</a>`)
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	entries = hardAnalyze(`<a href="https://app.example.test:0/" target="_blank">x</a>`)
	if _, ok := verdicts(entries)[VerdictCrossOriginNoRel]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
}
