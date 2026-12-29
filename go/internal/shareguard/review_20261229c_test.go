package shareguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29c (third pass): the same API reached
// through a parenthesised/comma/assignment receiver, an
// array-index or object-property alias, an IIFE
// parameter/return, a destructured or nested Reflect.get,
// a computed key built by ternary/join/concat/String or a
// destructured key, Reflect.get over the frames object,
// or a named frame whose name is itself a judged
// property inventories like the direct form. A lookalike
// or mutated alias, the wrong array element, a get taken
// from a lookalike, a key that resolves elsewhere, a
// member frames chain and inert text stay quiet.
func TestReview20261229cIndirectBindings(t *testing.T) {
	has := func(body string) bool {
		for _, e := range Analyze([]models.Exchange{{IdentityLabel: "alice",
			Method: "GET", Status: 200, URL: "https://app.example.test/x",
			ResponseBody: body}}) {
			if e.Verdict == VerdictShare {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"paren receiver":           `<script>(navigator).share({})</script>`,
		"comma receiver":           `<script>(0,navigator).share({})</script>`,
		"assign expr receiver":     `<script>(zz=navigator).share({})</script>`,
		"array index alias":        `<script>const zz=[foo,navigator][1];zz.share({})</script>`,
		"object prop alias":        `<script>const oo={zz:navigator};oo.zz.share({})</script>`,
		"object destructure alias": `<script>const oo={zz:navigator};const {zz}=oo;zz.share({})</script>`,
		"iife param":               `<script>((zz)=>zz.share({}))(navigator)</script>`,
		"iife return":              `<script>(()=>navigator)().share({})</script>`,
		"reflect destructure get":  `<script>const {get}=Reflect;get(navigator,'share').call(navigator,{})</script>`,
		"reflect nested":           `<script>Reflect.get(Reflect.get(window,'window'),'navigator').share({})</script>`,
		"computed ternary":         `<script>navigator[true?'share':'other']({})</script>`,
		"computed join":            `<script>navigator[['sha','re'].join('')]({})</script>`,
		"computed concat method":   `<script>navigator['sha'.concat('re')]({})</script>`,
		"computed String":          `<script>navigator[String('share')]({})</script>`,
		"key destructure":          `<script>const {kk}={kk:'share'};navigator[kk]({})</script>`,
		"key array destructure":    `<script>const [kk]=['share'];navigator[kk]({})</script>`,
		"reflect frames get":       `<script>Reflect.get(window.frames,'cast').navigator.share({})</script>`,
		"named frame known name":   `<script>frames.navigator.navigator.share({})</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"object prop lookalike":      `<script>const oo={zz:foo};oo.zz.share({})</script>`,
		"object mutated":             `<script>const oo={zz:navigator};oo.zz=foo;oo.zz.share({})</script>`,
		"array index wrong":          `<script>const zz=[navigator,foo][1];zz.share({})</script>`,
		"iife param lookalike":       `<script>((zz)=>zz.share({}))(foo)</script>`,
		"reflect get from lookalike": `<script>const {get}=foo;get(navigator,'share').call(navigator,{})</script>`,
		"computed ternary other":     `<script>navigator[true?'other':'share']({})</script>`,
		"computed join separator":    `<script>navigator[['sha','re'].join('-')]({})</script>`,
		"member frames known":        `<script>foo.frames.navigator.navigator.share({})</script>`,
		"inert string":               `<script>var s='(navigator).share'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
