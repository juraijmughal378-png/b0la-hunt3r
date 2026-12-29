package pingguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane BH third pass (2026-12-29): HTML tokenizer states
// — quotes in unquoted values are data, tag names run
// to whitespace//> (a.foo/base.foo are unknown
// elements), a tag open needs an ASCII letter, and
// ASCII-only case folding keeps Kelvin/invalid-UTF-8
// prefixes from shifting the scan.
func TestLaneBH20261229cTagTokenizerStates(t *testing.T) {
	join := func(parts ...string) string {
		return strings.Join(parts, "")
	}
	cross := []string{
		join(`<a title=it`, `'`, `s href="/x" ping="https://analytics.example.test/p">x</a>`),
		strings.Repeat("\u212a", 8) +
			`<a href="/x" ping="https://analytics.example.test/p">x</a>`,
		strings.Repeat("\xff", 4) +
			`<a href="/x" ping="https://analytics.example.test/p">x</a>`,
		// Control: quoted > does not end the tag.
		`<a title="a > b" href="/x" ping="https://analytics.example.test/p">x</a>`,
	}
	for _, body := range cross {
		got := Analyze([]models.Exchange{
			page("https://app.example.test/home", body)})
		if by := verdicts(got); by[VerdictCrossOriginPing].Hits != 1 {
			t.Errorf("cross-origin ping missed %q: %+v", body, got)
		}
	}
	inert := []string{
		`<a.foo href="/x" ping="https://analytics.example.test/p">x</a>`,
		`<3 a href="/x" ping="https://analytics.example.test/p">`,
		`<script.foo><a href="/x" ping="/track">x</a></script.foo>` +
			`<a href="/y" ping="/track">y</a>`, // judged below as same-origin
	}
	for _, body := range inert[:2] {
		if got := Analyze([]models.Exchange{
			page("https://app.example.test/home", body)}); len(got) != 0 {
			t.Errorf("inert ping flagged %q: %+v", body, got)
		}
	}
	// base.foo is not a base element: the relative ping
	// stays same-origin. script.foo does not swallow
	// the links inside it either (2 same-origin hits).
	got := Analyze([]models.Exchange{page(
		"https://app.example.test/home",
		`<base.foo href="https://analytics.example.test/">`+
			`<a href="/x" ping="/track">x</a>`)})
	if by := verdicts(got); by[VerdictSameOriginPing].Hits != 1 ||
		by[VerdictCrossOriginPing].Hits != 0 {
		t.Errorf("base.foo treated as base: %+v", got)
	}
	got = Analyze([]models.Exchange{
		page("https://app.example.test/home", inert[2])})
	if by := verdicts(got); by[VerdictSameOriginPing].Hits != 2 {
		t.Errorf("script.foo swallowed links: %+v", got)
	}
}
