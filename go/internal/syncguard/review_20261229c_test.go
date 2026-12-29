package syncguard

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
			if e.Verdict == VerdictRegister || e.Verdict == VerdictManager {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"paren receiver":           `<script>(reg.sync).register('x')</script>`,
		"comma receiver":           `<script>(0,reg.sync).register('x')</script>`,
		"assign expr receiver":     `<script>(zz=reg.sync).register('x')</script>`,
		"array index alias":        `<script>const zz=[foo,reg.sync][1];zz.register('x')</script>`,
		"object prop alias":        `<script>const oo={zz:reg.sync};oo.zz.register('x')</script>`,
		"object destructure alias": `<script>const oo={zz:reg.sync};const {zz}=oo;zz.register('x')</script>`,
		"iife param":               `<script>((zz)=>zz.register('x'))(reg.sync)</script>`,
		"iife return":              `<script>(()=>reg.sync)().register('x')</script>`,
		"reflect destructure get":  `<script>const {get}=Reflect;get(reg.sync,'register').call(reg.sync,'x')</script>`,
		"reflect nested":           `<script>Reflect.get(Reflect.get(reg,'sync'),'register').call(reg.sync,'x')</script>`,
		"computed ternary":         `<script>reg.sync[true?'register':'other']('x')</script>`,
		"computed join":            `<script>reg.sync[['reg','ister'].join('')]('x')</script>`,
		"computed concat method":   `<script>reg.sync['reg'.concat('ister')]('x')</script>`,
		"computed String":          `<script>reg.sync[String('register')]('x')</script>`,
		"key destructure":          `<script>const {kk}={kk:'register'};reg.sync[kk]('x')</script>`,
		"key array destructure":    `<script>const [kk]=['register'];reg.sync[kk]('x')</script>`,
		"reflect frames get":       `<script>(await Reflect.get(frames,'cast').navigator.serviceWorker.ready).sync.register('x')</script>`,
		"named frame known name":   `<script>if(frames.SyncManager.SyncManager){}</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"object prop lookalike":      `<script>const oo={zz:foo};oo.zz.other('x')</script>`,
		"object mutated":             `<script>const oo={zz:reg.sync};oo.zz=foo;oo.zz.register('x')</script>`,
		"array index wrong":          `<script>const zz=[reg.sync,foo][1];zz.other('x')</script>`,
		"iife param lookalike":       `<script>((zz)=>zz.other('x'))(foo)</script>`,
		"reflect get from lookalike": `<script>const {get}=foo;get(reg.sync,'register').call(reg.sync,'x')</script>`,
		"computed ternary other":     `<script>reg.sync[true?'other':'register']('x')</script>`,
		"computed join separator":    `<script>reg.sync[['reg','ister'].join('-')]('x')</script>`,
		"member frames known":        `<script>if(foo.frames.SyncManager.SyncManager){}</script>`,
		"inert string":               `<script>var s='(reg.sync).register'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
