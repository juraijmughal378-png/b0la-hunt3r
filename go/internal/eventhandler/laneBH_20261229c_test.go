package eventhandler

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane BH third pass (2026-12-29): HTML tokenizer states
// the quote-aware tag scan got wrong — a quote inside an
// unquoted attribute value or an attribute name is data,
// not a delimiter; a tag name runs until whitespace, /
// or > (script.foo is an unknown element, not script);
// a tag open needs an ASCII letter; and tag/attribute
// names fold ASCII case only, so a Kelvin sign or
// invalid UTF-8 before a tag cannot shift the scan.
func TestLaneBH20261229cTagTokenizerStates(t *testing.T) {
	join := func(parts ...string) string {
		return strings.Join(parts, "")
	}
	live := []string{
		// Apostrophe in an unquoted value / attr name.
		join(`<button title=it`, `'`, `s onclick="eval(x)">a</button>`),
		join(`<button data-x`, `'`, `y onclick="eval(x)">a</button>`),
		// Unknown elements spelled like inert ones:
		// their children are parsed markup.
		`<script.foo><button onclick="eval(x)">a</button></script.foo>`,
		`<svg.foo><button onclick="eval(x)">a</button></svg.foo>`,
		`<title.foo><button onclick="eval(x)">a</button></title.foo>`,
		// Encoding prefixes must not shift name reads:
		// the script stays inert and the button after
		// it stays live, whatever precedes them.
		strings.Repeat("\u212a", 8) +
			`<script>var s="<button onclick=eval(x)>";</script>` +
			`<button onclick="eval(x)">a</button>`,
		strings.Repeat("\xff", 4) +
			`<script>var s="<button onclick=eval(x)>";</script>` +
			`<button onclick="eval(x)">a</button>`,
		// A Kelvin-sign lookalike is not a duplicate of
		// onclick: the real second attribute applies.
		join(`<button onclic`, "\u212a", `="save()" onclick="eval(x)">a</button>`),
	}
	for _, body := range live {
		got := Analyze([]models.Exchange{
			page("https://app.example.test/home", body)})
		if len(got) != 1 || got[0].Verdict != VerdictDangerousHandler ||
			got[0].Hits != 1 {
			t.Errorf("live handler missed/misjudged %q: %+v", body, got)
		}
	}
	inert := []string{
		// Tag open without an ASCII letter is text.
		`<3 button onclick="eval(x)">`,
		// Kelvin-sign attribute name is not onclick.
		join(`<button onclic`, "\u212a", `="eval(x)">a</button>`),
	}
	for _, body := range inert {
		if got := Analyze([]models.Exchange{
			page("https://app.example.test/home", body)}); len(got) != 0 {
			t.Errorf("inert handler text flagged %q: %+v", body, got)
		}
	}
	// Controls: quoted values still swallow > and the
	// other quote; ASCII case still folds; first
	// duplicate still wins.
	for _, body := range []string{
		`<button title="it's > x" onclick="eval(x)">a</button>`,
		`<BUTTON ONCLICK="eval(x)">a</BUTTON>`,
		`<button onclick='eval("x>y")'>a</button>`,
	} {
		got := Analyze([]models.Exchange{
			page("https://app.example.test/home", body)})
		if len(got) != 1 || got[0].Verdict != VerdictDangerousHandler {
			t.Errorf("control handler missed %q: %+v", body, got)
		}
	}
	got := Analyze([]models.Exchange{page(
		"https://app.example.test/home",
		`<button onclick="save()" ONCLICK="eval(x)">a</button>`)})
	if len(got) != 1 || got[0].Verdict != VerdictInlineHandlers {
		t.Errorf("duplicate control: %+v", got)
	}
}
