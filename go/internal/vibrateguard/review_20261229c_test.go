package vibrateguard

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
			if e.Verdict == VerdictVibrate {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"paren receiver":           `<script>(navigator).vibrate(200)</script>`,
		"comma receiver":           `<script>(0,navigator).vibrate(200)</script>`,
		"assign expr receiver":     `<script>(zz=navigator).vibrate(200)</script>`,
		"array index alias":        `<script>const zz=[foo,navigator][1];zz.vibrate(200)</script>`,
		"object prop alias":        `<script>const oo={zz:navigator};oo.zz.vibrate(200)</script>`,
		"object destructure alias": `<script>const oo={zz:navigator};const {zz}=oo;zz.vibrate(200)</script>`,
		"iife param":               `<script>((zz)=>zz.vibrate(200))(navigator)</script>`,
		"iife return":              `<script>(()=>navigator)().vibrate(200)</script>`,
		"reflect destructure get":  `<script>const {get}=Reflect;get(navigator,'vibrate').call(navigator,200)</script>`,
		"reflect nested":           `<script>Reflect.get(Reflect.get(window,'window'),'navigator').vibrate(200)</script>`,
		"computed ternary":         `<script>navigator[true?'vibrate':'other'](200)</script>`,
		"computed join":            `<script>navigator[['vib','rate'].join('')](200)</script>`,
		"computed concat method":   `<script>navigator['vib'.concat('rate')](200)</script>`,
		"computed String":          `<script>navigator[String('vibrate')](200)</script>`,
		"key destructure":          `<script>const {kk}={kk:'vibrate'};navigator[kk](200)</script>`,
		"key array destructure":    `<script>const [kk]=['vibrate'];navigator[kk](200)</script>`,
		"reflect frames get":       `<script>Reflect.get(window.frames,'cast').navigator.vibrate(200)</script>`,
		"named frame known name":   `<script>frames.navigator.navigator.vibrate(200)</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"object prop lookalike":      `<script>const oo={zz:foo};oo.zz.vibrate(200)</script>`,
		"object mutated":             `<script>const oo={zz:navigator};oo.zz=foo;oo.zz.vibrate(200)</script>`,
		"array index wrong":          `<script>const zz=[navigator,foo][1];zz.vibrate(200)</script>`,
		"iife param lookalike":       `<script>((zz)=>zz.vibrate(200))(foo)</script>`,
		"reflect get from lookalike": `<script>const {get}=foo;get(navigator,'vibrate').call(navigator,200)</script>`,
		"computed ternary other":     `<script>navigator[true?'other':'vibrate'](200)</script>`,
		"computed join separator":    `<script>navigator[['vib','rate'].join('-')](200)</script>`,
		"member frames known":        `<script>foo.frames.navigator.navigator.vibrate(200)</script>`,
		"inert string":               `<script>var s='(navigator).vibrate'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
