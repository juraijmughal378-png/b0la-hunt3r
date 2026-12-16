package fontguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hardAnalyze(url, body string) []Entry {
	return Analyze([]models.Exchange{page(url, body)})
}

// Commented-out or quoted @font-face blocks never apply; a
// commented hint does not cover a font; commented src /
// font-display descriptors do not count.
func TestHardeningCommentedAndQuotedInert(t *testing.T) {
	bodies := []string{
		`<style>/* @font-face{src:url(http://evil.example.test/f.woff2)} */</style>`,
		`<style>a{content:"@font-face{src:url(http://evil.example.test/f.woff2)}"}</style>`,
		`<!-- <style>@font-face{src:url(http://evil.example.test/f.woff2)}</style> -->`,
		`<p>@font-face{src:url(http://evil.example.test/f.woff2)}</p>`,
	}
	for _, body := range bodies {
		if entries := hardAnalyze(covURL, body); len(entries) != 0 {
			t.Fatalf("%q: entries = %+v, want none", body, entries)
		}
	}
	// Commented preconnect is no hint.
	body := `<!-- <link rel="preconnect" href="https://fonts.example.test" crossorigin> -->` +
		`<style>@font-face{src:url(https://fonts.example.test/f.woff2);font-display:swap}</style>`
	entries := hardAnalyze(covURL, body)
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginNoCORSHint {
		t.Fatalf("commented hint entries = %+v", entries)
	}
	// Commented font-display does not suppress the verdict;
	// a font-family string naming it does not either.
	for _, style := range []string{
		`@font-face{src:url(/f.woff2);/*font-display:swap*/}`,
		`@font-face{font-family:";font-display:swap";src:url(/f.woff2)}`,
	} {
		entries := hardAnalyze(covURL, `<style>`+style+`</style>`)
		if verdicts(entries)[VerdictNoFontDisplay].Hits != 1 {
			t.Fatalf("%s entries = %+v, want no-display", style, entries)
		}
	}
}

// Font and hint URLs resolve as browsers resolve them:
// backslash authorities are cross-origin, default ports
// (incl. leading zeros) and trailing dots are same-origin,
// a :443 hint covers a portless font, entity-encoded hint
// hosts decode, and title lookalikes / quoted > in link
// tags neither invent nor hide a hint.
func TestHardeningURLResolutionAndHints(t *testing.T) {
	cross := []string{
		`@font-face{src:url("https:\\\\fonts.example.test\\font.woff2");font-display:swap}`,
		`@font-face{src:url("\\\\fonts.example.test\\font.woff2");font-display:swap}`,
	}
	for _, style := range cross {
		entries := hardAnalyze(covURL, `<style>`+style+`</style>`)
		if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginNoCORSHint {
			t.Fatalf("%s entries = %+v, want cross no-hint", style, entries)
		}
	}
	same := []string{
		`@font-face{src:url(https://app.example.test:0443/f.woff2);font-display:swap}`,
		`@font-face{src:url(https://app.example.test./f.woff2);font-display:swap}`,
	}
	for _, style := range same {
		entries := hardAnalyze(covURL, `<style>`+style+`</style>`)
		if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginFont {
			t.Fatalf("%s entries = %+v, want same-origin", style, entries)
		}
	}
	hinted := []string{
		`<link rel="preconnect" href="https://fonts.example.test:443" crossorigin>`,
		`<link title="a>b" rel="preconnect" href="https://fonts&#46;example.test" crossorigin>`,
	}
	for _, link := range hinted {
		body := link + `<style>@font-face{src:url(https://fonts.example.test/f.woff2);font-display:swap}</style>`
		entries := hardAnalyze(covURL, body)
		if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginFont {
			t.Fatalf("%s entries = %+v, want hinted cross", link, entries)
		}
	}
	lookalike := `<link title="rel=preconnect crossorigin" href="https://fonts.example.test">` +
		`<style>@font-face{src:url(https://fonts.example.test/f.woff2);font-display:swap}</style>`
	entries := hardAnalyze(covURL, lookalike)
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginNoCORSHint {
		t.Fatalf("lookalike hint entries = %+v", entries)
	}
}

// A comment may sit between @font-face and its block; an
// unclosed block is closed by EOF in CSS; a local() name
// that looks like url(...) is not a fetch; CSS escapes in
// an unquoted url decode before judging the scheme.
func TestHardeningCSSSyntaxForms(t *testing.T) {
	body := `<style>@font-face /* brand */ {src:url(/f.woff2);font-display:swap}</style>`
	if entries := hardAnalyze(covURL, body); len(entries) != 1 ||
		entries[0].Verdict != VerdictSameOriginFont {
		t.Fatalf("comment-before-block entries = %+v", entries)
	}
	body = `<style>@font-face{font-family:X;src:url(http://cdn.example.test/f.woff2);font-display:swap</style>`
	if entries := hardAnalyze(covURL, body); verdicts(entries)[VerdictHTTPFont].Hits != 1 {
		t.Fatalf("unclosed entries = %+v, want loud http", entries)
	}
	body = `<style>@font-face{src:local("url(http://evil.example.test/f)");font-display:swap}</style>`
	entries := hardAnalyze(covURL, body)
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginFont || entries[0].Hits != 1 {
		t.Fatalf("local lookalike entries = %+v", entries)
	}
	body = `<style>@font-face{src:url(\68 ttp://cdn.example.test/f.woff2);font-display:swap}</style>`
	if entries := hardAnalyze(covURL, body); verdicts(entries)[VerdictHTTPFont].Hits != 1 {
		t.Fatalf("css escape entries = %+v, want loud http", entries)
	}
}

// Huge stylesheets aggregate exact hits; a unicode family
// name is never recorded.
func TestHardeningHugeAndUnicode(t *testing.T) {
	body := "<style>" + strings.Repeat("a{color:red}", 5000) +
		strings.Repeat(`@font-face{font-family:"Fønt ☃";src:url(/f.woff2);font-display:swap}`, 40) +
		"</style>"
	entries := hardAnalyze(covURL, body)
	if len(entries) != 1 || entries[0].Hits != 40 {
		t.Fatalf("huge entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "Fønt") {
		t.Fatalf("detail leaks family: %s", entries[0].Detail())
	}
}

// CSS escape spellings in url() decode; unterminated
// comment/string/block shapes terminate cleanly.
func TestHardeningCSSEscapeEdges(t *testing.T) {
	for _, style := range []string{
		`@font-face{src:url("http\://cdn.example.test/f.woff2");font-display:swap}`,
		`@font-face{src:url(\000068ttp://cdn.example.test/f.woff2);font-display:swap}`,
	} {
		entries := hardAnalyze(covURL, `<style>`+style+`</style>`)
		if verdicts(entries)[VerdictHTTPFont].Hits != 1 {
			t.Fatalf("%s entries = %+v, want loud http", style, entries)
		}
	}
	for _, body := range []string{
		`<style>/* unterminated @font-face{src:url(http://evil.example.test/f)}`,
		`<style>@font-face{font-family:"unterminated;src:url(/f.woff2)}</style>`,
		`<!-- unterminated <style>@font-face{src:url(/f.woff2)}</style>`,
		`@font-face{src:url(/f.woff2);font-display:swap}`,
	} {
		_ = hardAnalyze(covURL, body)
	}
	entries := hardAnalyze(covURL, `@font-face{src:url(/f.woff2);font-display:swap}`)
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginFont {
		t.Fatalf("bare css entries = %+v", entries)
	}
}
