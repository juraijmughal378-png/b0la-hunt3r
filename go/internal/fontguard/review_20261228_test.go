package fontguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: CSS escape spellings of identifiers.
// A CSS ident may spell any character as an escape, and the
// at-keyword / descriptor / function names are compared after
// unescaping, so @\66ont-face, \73rc: and \75rl(...) are
// exactly @font-face, src: and url(...) to a browser. The
// scanner matched those names literally, so an http font on
// an https page spelled with escapes evaded the loud verdict
// entirely (escapes inside the url() argument were already
// decoded; escapes in the names around it were not).

func review20261228Analyze(body string) []Entry {
	return Analyze([]models.Exchange{
		page("https://app.example.test/app", body),
	})
}

func TestReview20261228CSSEscapedIdents(t *testing.T) {
	// Escaped at-keyword: \66 is 'f'.
	entries := review20261228Analyze(
		`<style>@\66ont-face{font-family:X;src:url(http://cdn.example.test/f.woff2);font-display:swap}</style>`)
	if e := verdicts(entries)[VerdictHTTPFont]; e.Hits != 1 || !e.Loud {
		t.Errorf("escaped at-keyword: want loud http x1, got %+v", entries)
	}
	// Escaped descriptor and function names: \73 is 's',
	// \75 is 'u'.
	entries = review20261228Analyze(
		`<style>@font-face{font-family:X;\73rc:\75rl(http://cdn.example.test/f.woff2);font-display:swap}</style>`)
	if e := verdicts(entries)[VerdictHTTPFont]; e.Hits != 1 || !e.Loud {
		t.Errorf("escaped src/url: want loud http x1, got %+v", entries)
	}
	// Escaped font-display name and value: \64 is 'd',
	// \73 is 's'. The face declares swap, so no
	// no-font-display entry and the shape records it.
	entries = review20261228Analyze(
		`<style>@font-face{font-family:X;src:url(/f.woff2);font-\64isplay:\73wap}</style>`)
	by := verdicts(entries)
	if _, ok := by[VerdictNoFontDisplay]; ok {
		t.Errorf("escaped font-display counted missing: %+v", entries)
	}
	if e, ok := by[VerdictSameOriginFont]; !ok ||
		len(e.Shapes) != 1 ||
		e.Shapes[0] != "src:relative:same-origin:no-format:display-swap" {
		t.Errorf("escaped font-display shape: %+v", entries)
	}
	// Positive control: the plain spelling still flags loud.
	entries = review20261228Analyze(
		`<style>@font-face{font-family:X;src:url(http://cdn.example.test/f.woff2);font-display:swap}</style>`)
	if e := verdicts(entries)[VerdictHTTPFont]; e.Hits != 1 || !e.Loud {
		t.Errorf("positive control plain @font-face: %+v", entries)
	}
	// Inert controls: an escaped lookalike at-rule name is a
	// different at-rule, and an escaped spelling quoted in a
	// string is text, not a rule.
	for _, body := range []string{
		`<style>@\66ont-face2{src:url(http://cdn.example.test/f.woff2)}</style>`,
		`<style>a{content:"@\66ont-face{src:url(http://cdn.example.test/f.woff2)}"}</style>`,
	} {
		if entries := review20261228Analyze(body); len(entries) != 0 {
			t.Errorf("inert control %q flagged: %+v", body, entries)
		}
	}
}
