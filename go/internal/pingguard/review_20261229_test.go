package pingguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane U: a <base href> re-targets every
// relative ping in the document. Ignoring it judged a
// cross-origin (or cleartext-downgrade) ping as the
// expected same-origin shape.
func TestReview20261229BaseHrefRetargetsRelativePing(t *testing.T) {
	cross := Analyze([]models.Exchange{page("https://app.example.test/home",
		`<base href="https://analytics.example.test/">`+
			`<a href="/x" ping="/track">x</a>`)})
	if by := verdicts(cross); by[VerdictCrossOriginPing].Hits != 1 ||
		by[VerdictSameOriginPing].Hits != 0 {
		t.Fatalf("base cross-origin: %+v", cross)
	}
	// First base with href wins, wherever it sits in tree
	// order; a later base is ignored.
	late := Analyze([]models.Exchange{page("https://app.example.test/home",
		`<a href="/x" ping="/track">x</a>`+
			`<base href="https://analytics.example.test/">`+
			`<base href="https://app.example.test/">`)})
	if by := verdicts(late); by[VerdictCrossOriginPing].Hits != 1 {
		t.Fatalf("late/first base: %+v", late)
	}
	// An http base on an https page downgrades a relative
	// ping to cleartext.
	down := Analyze([]models.Exchange{page("https://app.example.test/home",
		`<base href="http://app.example.test/">`+
			`<a href="/x" ping="/track">x</a>`)})
	if by := verdicts(down); by[VerdictPingDowngrade].Hits != 1 ||
		!by[VerdictPingDowngrade].Loud {
		t.Fatalf("base downgrade: %+v", down)
	}
	// Positive controls: same-origin base keeps the
	// expected shape, an absolute ping is unaffected by
	// the base, a base quoted in a comment or carrying a
	// data:/javascript: scheme does not retarget, and a
	// relative base path stays same-origin.
	for name, body := range map[string]string{
		"same-origin base": `<base href="https://app.example.test/sub/">` +
			`<a href="/x" ping="/track">x</a>`,
		"absolute ping": `<base href="https://analytics.example.test/">` +
			`<a href="/x" ping="https://app.example.test/track">x</a>`,
		"commented base": `<!-- <base href="https://analytics.example.test/"> -->` +
			`<a href="/x" ping="/track">x</a>`,
		"data base": `<base href="data:text/html,hi">` +
			`<a href="/x" ping="/track">x</a>`,
		"javascript base": `<base href="javascript:hi">` +
			`<a href="/x" ping="/track">x</a>`,
		"relative base": `<base href="/sub/">` +
			`<a href="/x" ping="track">x</a>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/home", body)})
		if by := verdicts(entries); by[VerdictSameOriginPing].Hits != 1 ||
			len(entries) != 1 {
			t.Fatalf("%s: %+v", name, entries)
		}
	}
}

// 2026-12-29 lane U: abrupt and incorrectly-closed
// comments end where browsers end them; a live link
// after one was swallowed as comment text.
func TestReview20261229AbruptCommentClose(t *testing.T) {
	for _, prefix := range []string{
		"<!-->", "<!--->", "<!-- note --!>",
	} {
		entries := Analyze([]models.Exchange{page(
			"https://app.example.test/home",
			prefix+`<a href="/x" ping="https://analytics.example.test/p">x</a>`)})
		if by := verdicts(entries); by[VerdictCrossOriginPing].Hits != 1 {
			t.Fatalf("prefix %q: %+v", prefix, entries)
		}
	}
	// Positive control: a normally-closed comment still
	// hides the markup inside it.
	hidden := Analyze([]models.Exchange{page(
		"https://app.example.test/home",
		`<!-- <a href="/x" ping="https://analytics.example.test/p">x</a> -->`+
			`<a href="/y" ping="/track">y</a>`)})
	if by := verdicts(hidden); by[VerdictSameOriginPing].Hits != 1 ||
		by[VerdictCrossOriginPing].Hits != 0 {
		t.Fatalf("commented link must stay hidden: %+v", hidden)
	}
}

// 2026-12-29 lane U: browsers read a special-scheme URL
// with missing/extra slashes as scheme://host; the
// slashless spelling of the page's own host was judged
// cross-origin.
func TestReview20261229SpecialSchemeSlashSpellings(t *testing.T) {
	for _, target := range []string{
		"https:app.example.test/track",
		"https:/app.example.test/track",
		"https:///app.example.test/track",
	} {
		entries := Analyze([]models.Exchange{page(
			"https://app.example.test/home",
			`<a href="/x" ping="`+target+`">x</a>`)})
		if by := verdicts(entries); by[VerdictSameOriginPing].Hits != 1 {
			t.Fatalf("target %q: %+v", target, entries)
		}
	}
	// Positive controls: the same spellings naming another
	// host stay cross-origin, and an http spelling still
	// downgrades.
	entries := Analyze([]models.Exchange{page(
		"https://app.example.test/home",
		`<a href="/x" ping="https:analytics.example.test/p">x</a>`+
			`<a href="/y" ping="http:app.example.test/track">y</a>`)})
	by := verdicts(entries)
	if by[VerdictCrossOriginPing].Hits != 1 ||
		by[VerdictPingDowngrade].Hits != 1 {
		t.Fatalf("controls: %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), "analytics.example") {
			t.Fatalf("detail leaks host: %s", e.Detail())
		}
	}
	// A protocol-relative page URL carries no scheme; a
	// relative ping on it stays same-origin, not bad-scheme.
	entries = Analyze([]models.Exchange{page(
		"//app.example.test/home",
		`<a href="/x" ping="/track">x</a>`)})
	if by := verdicts(entries); by[VerdictSameOriginPing].Hits != 1 {
		t.Fatalf("protocol-relative page: %+v", entries)
	}
}
