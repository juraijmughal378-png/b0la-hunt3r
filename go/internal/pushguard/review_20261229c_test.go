package pushguard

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
			if e.Verdict == VerdictSubscribe {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"paren receiver":           `<script>(reg.pushManager).subscribe({})</script>`,
		"comma receiver":           `<script>(0,reg.pushManager).subscribe({})</script>`,
		"assign expr receiver":     `<script>(zz=reg.pushManager).subscribe({})</script>`,
		"array index alias":        `<script>const zz=[foo,reg.pushManager][1];zz.subscribe({})</script>`,
		"object prop alias":        `<script>const oo={zz:reg.pushManager};oo.zz.subscribe({})</script>`,
		"object destructure alias": `<script>const oo={zz:reg.pushManager};const {zz}=oo;zz.subscribe({})</script>`,
		"iife param":               `<script>((zz)=>zz.subscribe({}))(reg.pushManager)</script>`,
		"iife return":              `<script>(()=>reg.pushManager)().subscribe({})</script>`,
		"reflect destructure get":  `<script>const {get}=Reflect;get(reg.pushManager,'subscribe').call(reg.pushManager,{})</script>`,
		"reflect nested":           `<script>Reflect.get(Reflect.get(reg,'pushManager'),'subscribe').call(reg.pushManager,{})</script>`,
		"computed ternary":         `<script>reg.pushManager[true?'subscribe':'other']({})</script>`,
		"computed join":            `<script>reg.pushManager[['sub','scribe'].join('')]({})</script>`,
		"computed concat method":   `<script>reg.pushManager['sub'.concat('scribe')]({})</script>`,
		"computed String":          `<script>reg.pushManager[String('subscribe')]({})</script>`,
		"key destructure":          `<script>const {kk}={kk:'subscribe'};reg.pushManager[kk]({})</script>`,
		"key array destructure":    `<script>const [kk]=['subscribe'];reg.pushManager[kk]({})</script>`,
		"reflect frames get":       `<script>(await Reflect.get(frames,'cast').navigator.serviceWorker.ready).pushManager.subscribe({})</script>`,
		"named frame known name":   `<script>(await frames.navigator.navigator.serviceWorker.ready).pushManager.subscribe({})</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"object prop lookalike":      `<script>const oo={zz:foo};oo.zz.other({})</script>`,
		"object mutated":             `<script>const oo={zz:reg.pushManager};oo.zz=foo;oo.zz.subscribe({})</script>`,
		"array index wrong":          `<script>const zz=[reg.pushManager,foo][1];zz.other({})</script>`,
		"iife param lookalike":       `<script>((zz)=>zz.other({}))(foo)</script>`,
		"reflect get from lookalike": `<script>const {get}=foo;get(reg.pushManager,'subscribe').call(reg.pushManager,{})</script>`,
		"computed ternary other":     `<script>reg.pushManager[true?'other':'subscribe']({})</script>`,
		"computed join separator":    `<script>reg.pushManager[['sub','scribe'].join('-')]({})</script>`,
		"member frames known":        `<script>foo.frames.navigator.navigator</script>`,
		"inert string":               `<script>var s='(reg.pushManager).subscribe'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
