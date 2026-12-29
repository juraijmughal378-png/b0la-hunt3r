package wakelockguard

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
			if e.Verdict == VerdictRequest {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"paren receiver":           `<script>(navigator.wakeLock).request('screen')</script>`,
		"comma receiver":           `<script>(0,navigator.wakeLock).request('screen')</script>`,
		"assign expr receiver":     `<script>(zz=navigator.wakeLock).request('screen')</script>`,
		"array index alias":        `<script>const zz=[foo,navigator.wakeLock][1];zz.request('screen')</script>`,
		"object prop alias":        `<script>const oo={zz:navigator.wakeLock};oo.zz.request('screen')</script>`,
		"object destructure alias": `<script>const oo={zz:navigator.wakeLock};const {zz}=oo;zz.request('screen')</script>`,
		"iife param":               `<script>((zz)=>zz.request('screen'))(navigator.wakeLock)</script>`,
		"iife return":              `<script>(()=>navigator.wakeLock)().request('screen')</script>`,
		"reflect destructure get":  `<script>const {get}=Reflect;get(navigator.wakeLock,'request').call(navigator.wakeLock,'screen')</script>`,
		"reflect nested":           `<script>Reflect.get(Reflect.get(window,'navigator'),'wakeLock').request('screen')</script>`,
		"computed ternary":         `<script>navigator.wakeLock[true?'request':'other']('screen')</script>`,
		"computed join":            `<script>navigator.wakeLock[['req','uest'].join('')]('screen')</script>`,
		"computed concat method":   `<script>navigator.wakeLock['req'.concat('uest')]('screen')</script>`,
		"computed String":          `<script>navigator.wakeLock[String('request')]('screen')</script>`,
		"key destructure":          `<script>const {kk}={kk:'request'};navigator.wakeLock[kk]('screen')</script>`,
		"key array destructure":    `<script>const [kk]=['request'];navigator.wakeLock[kk]('screen')</script>`,
		"reflect frames get":       `<script>Reflect.get(window.frames,'cast').navigator.wakeLock.request('screen')</script>`,
		"named frame known name":   `<script>frames.navigator.navigator.wakeLock.request('screen')</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"object prop lookalike":      `<script>const oo={zz:foo};oo.zz.request('screen')</script>`,
		"object mutated":             `<script>const oo={zz:navigator.wakeLock};oo.zz=foo;oo.zz.request('screen')</script>`,
		"array index wrong":          `<script>const zz=[navigator.wakeLock,foo][1];zz.request('screen')</script>`,
		"iife param lookalike":       `<script>((zz)=>zz.request('screen'))(foo)</script>`,
		"reflect get from lookalike": `<script>const {get}=foo;get(navigator.wakeLock,'request').call(navigator.wakeLock,'screen')</script>`,
		"computed ternary other":     `<script>navigator.wakeLock[true?'other':'request']('screen')</script>`,
		"computed join separator":    `<script>navigator.wakeLock[['req','uest'].join('-')]('screen')</script>`,
		"member frames known":        `<script>foo.frames.navigator.navigator.wakeLock.request('screen')</script>`,
		"inert string":               `<script>var s='(navigator.wakeLock).request'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
