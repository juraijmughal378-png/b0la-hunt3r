package protocolhandlerguard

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
			if e.Verdict == VerdictRegister {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"paren receiver":           `<script>(navigator).registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"comma receiver":           `<script>(0,navigator).registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"assign expr receiver":     `<script>(zz=navigator).registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"array index alias":        `<script>const zz=[foo,navigator][1];zz.registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"object prop alias":        `<script>const oo={zz:navigator};oo.zz.registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"object destructure alias": `<script>const oo={zz:navigator};const {zz}=oo;zz.registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"iife param":               `<script>((zz)=>zz.registerProtocolHandler('web+demo','https://app.example.test/h'))(navigator)</script>`,
		"iife return":              `<script>(()=>navigator)().registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"reflect destructure get":  `<script>const {get}=Reflect;get(navigator,'registerProtocolHandler').call(navigator,'web+demo','https://app.example.test/h')</script>`,
		"reflect nested":           `<script>Reflect.get(Reflect.get(window,'window'),'navigator').registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"computed ternary":         `<script>navigator[true?'registerProtocolHandler':'other']('web+demo','https://app.example.test/h')</script>`,
		"computed join":            `<script>navigator[['reg','isterProtocolHandler'].join('')]('web+demo','https://app.example.test/h')</script>`,
		"computed concat method":   `<script>navigator['reg'.concat('isterProtocolHandler')]('web+demo','https://app.example.test/h')</script>`,
		"computed String":          `<script>navigator[String('registerProtocolHandler')]('web+demo','https://app.example.test/h')</script>`,
		"key destructure":          `<script>const {kk}={kk:'registerProtocolHandler'};navigator[kk]('web+demo','https://app.example.test/h')</script>`,
		"key array destructure":    `<script>const [kk]=['registerProtocolHandler'];navigator[kk]('web+demo','https://app.example.test/h')</script>`,
		"reflect frames get":       `<script>Reflect.get(window.frames,'cast').navigator.registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"named frame known name":   `<script>frames.navigator.navigator.registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"object prop lookalike":      `<script>const oo={zz:foo};oo.zz.registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"object mutated":             `<script>const oo={zz:navigator};oo.zz=foo;oo.zz.registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"array index wrong":          `<script>const zz=[navigator,foo][1];zz.registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"iife param lookalike":       `<script>((zz)=>zz.registerProtocolHandler('web+demo','https://app.example.test/h'))(foo)</script>`,
		"reflect get from lookalike": `<script>const {get}=foo;get(navigator,'registerProtocolHandler').call(navigator,'web+demo','https://app.example.test/h')</script>`,
		"computed ternary other":     `<script>navigator[true?'other':'registerProtocolHandler']('web+demo','https://app.example.test/h')</script>`,
		"computed join separator":    `<script>navigator[['reg','isterProtocolHandler'].join('-')]('web+demo','https://app.example.test/h')</script>`,
		"member frames known":        `<script>foo.frames.navigator.navigator.registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"inert string":               `<script>var s='(navigator).registerProtocolHandler'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
