package serialguard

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
			if e.Verdict == VerdictRequestPort {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"paren receiver":           `<script>(navigator.serial).requestPort()</script>`,
		"comma receiver":           `<script>(0,navigator.serial).requestPort()</script>`,
		"assign expr receiver":     `<script>(zz=navigator.serial).requestPort()</script>`,
		"array index alias":        `<script>const zz=[foo,navigator.serial][1];zz.requestPort()</script>`,
		"object prop alias":        `<script>const oo={zz:navigator.serial};oo.zz.requestPort()</script>`,
		"object destructure alias": `<script>const oo={zz:navigator.serial};const {zz}=oo;zz.requestPort()</script>`,
		"iife param":               `<script>((zz)=>zz.requestPort())(navigator.serial)</script>`,
		"iife return":              `<script>(()=>navigator.serial)().requestPort()</script>`,
		"reflect destructure get":  `<script>const {get}=Reflect;get(navigator.serial,'requestPort').call(navigator.serial)</script>`,
		"reflect nested":           `<script>Reflect.get(Reflect.get(window,'navigator'),'serial').requestPort()</script>`,
		"computed ternary":         `<script>navigator.serial[true?'requestPort':'other']()</script>`,
		"computed join":            `<script>navigator.serial[['req','uestPort'].join('')]()</script>`,
		"computed concat method":   `<script>navigator.serial['req'.concat('uestPort')]()</script>`,
		"computed String":          `<script>navigator.serial[String('requestPort')]()</script>`,
		"key destructure":          `<script>const {kk}={kk:'requestPort'};navigator.serial[kk]()</script>`,
		"key array destructure":    `<script>const [kk]=['requestPort'];navigator.serial[kk]()</script>`,
		"reflect frames get":       `<script>Reflect.get(window.frames,'cast').navigator.serial.requestPort()</script>`,
		"named frame known name":   `<script>frames.navigator.navigator.serial.requestPort()</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"object prop lookalike":      `<script>const oo={zz:foo};oo.zz.requestPort()</script>`,
		"object mutated":             `<script>const oo={zz:navigator.serial};oo.zz=foo;oo.zz.requestPort()</script>`,
		"array index wrong":          `<script>const zz=[navigator.serial,foo][1];zz.requestPort()</script>`,
		"iife param lookalike":       `<script>((zz)=>zz.requestPort())(foo)</script>`,
		"reflect get from lookalike": `<script>const {get}=foo;get(navigator.serial,'requestPort').call(navigator.serial)</script>`,
		"computed ternary other":     `<script>navigator.serial[true?'other':'requestPort']()</script>`,
		"computed join separator":    `<script>navigator.serial[['req','uestPort'].join('-')]()</script>`,
		"member frames known":        `<script>foo.frames.navigator.navigator.serial.requestPort()</script>`,
		"inert string":               `<script>var s='(navigator.serial).requestPort'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
