package fontguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane BH third pass (2026-12-29): HTML tokenizer states
// — quotes in unquoted values are data, tag names run
// to whitespace//> (style.foo/link.foo are unknown
// elements), and ASCII-only case folding keeps
// Kelvin/invalid-UTF-8 prefixes from shifting the scan.
func TestLaneBH20261229cTagTokenizerStates(t *testing.T) {
	face := strings.Join([]string{
		`@font-face{font-family:X;`,
		`src:url(http://cdn.example.test/f.woff2);`,
		`font-display:swap}`,
	}, "")
	live := []string{
		`<style title=it's type="text/css">` + face + `</style>`,
		strings.Repeat("\u212a", 8) + `<style>` + face + `</style>`,
		strings.Repeat("\xff", 4) + `<style>` + face + `</style>`,
		// Control: quoted > does not end the tag.
		`<style title="a > b">` + face + `</style>`,
	}
	for _, body := range live {
		got := Analyze([]models.Exchange{
			page("https://app.example.test/app", body)})
		if by := verdicts(got); by[VerdictHTTPFont].Hits != 1 {
			t.Errorf("http font missed %q: %+v", body, got)
		}
	}
	inert := []string{
		`<style.foo>` + face + `</style.foo>`,
		`<style_foo>` + face + `</style_foo>`,
		`<3 style>` + face,
	}
	for _, body := range inert {
		if got := Analyze([]models.Exchange{
			page("https://app.example.test/app", body)}); len(got) != 0 {
			t.Errorf("inert style flagged %q: %+v", body, got)
		}
	}
	// link.foo is not a preconnect hint: the cross-origin
	// https font keeps the no-CORS-hint verdict, while a
	// real link control earns the hint verdict.
	httpsFace := strings.Replace(face, "http://", "https://", 1)
	got := Analyze([]models.Exchange{page(
		"https://app.example.test/app",
		`<link.foo rel="preconnect" crossorigin href="https://cdn.example.test">`+
			`<style>`+httpsFace+`</style>`)})
	if by := verdicts(got); by[VerdictCrossOriginNoCORSHint].Hits != 1 ||
		by[VerdictCrossOriginFont].Hits != 0 {
		t.Errorf("link.foo treated as preconnect: %+v", got)
	}
	got = Analyze([]models.Exchange{page(
		"https://app.example.test/app",
		`<link rel="preconnect" crossorigin href="https://cdn.example.test">`+
			`<style>`+httpsFace+`</style>`)})
	if by := verdicts(got); by[VerdictCrossOriginFont].Hits != 1 {
		t.Errorf("preconnect control missed: %+v", got)
	}
}
