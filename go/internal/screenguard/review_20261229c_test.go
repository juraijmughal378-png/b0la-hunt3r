package screenguard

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
			if e.Verdict == VerdictExit {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"paren receiver":           `<script>(document).exitFullscreen()</script>`,
		"comma receiver":           `<script>(0,document).exitFullscreen()</script>`,
		"assign expr receiver":     `<script>(zz=document).exitFullscreen()</script>`,
		"array index alias":        `<script>const zz=[foo,document][1];zz.exitFullscreen()</script>`,
		"object prop alias":        `<script>const oo={zz:document};oo.zz.exitFullscreen()</script>`,
		"object destructure alias": `<script>const oo={zz:document};const {zz}=oo;zz.exitFullscreen()</script>`,
		"iife param":               `<script>((zz)=>zz.exitFullscreen())(document)</script>`,
		"iife return":              `<script>(()=>document)().exitFullscreen()</script>`,
		"reflect destructure get":  `<script>const {get}=Reflect;get(document,'exitFullscreen').call(document)</script>`,
		"reflect nested":           `<script>Reflect.get(Reflect.get(window,'window'),'document').exitFullscreen()</script>`,
		"computed ternary":         `<script>document[true?'exitFullscreen':'other']()</script>`,
		"computed join":            `<script>document[['exi','tFullscreen'].join('')]()</script>`,
		"computed concat method":   `<script>document['exi'.concat('tFullscreen')]()</script>`,
		"computed String":          `<script>document[String('exitFullscreen')]()</script>`,
		"key destructure":          `<script>const {kk}={kk:'exitFullscreen'};document[kk]()</script>`,
		"key array destructure":    `<script>const [kk]=['exitFullscreen'];document[kk]()</script>`,
		"reflect frames get":       `<script>Reflect.get(frames,'cast').document.exitFullscreen()</script>`,
		"named frame known name":   `<script>frames.document.document.exitFullscreen()</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"object prop lookalike":      `<script>const oo={zz:foo};oo.zz.other()</script>`,
		"object mutated":             `<script>const oo={zz:document};oo.zz=foo;oo.zz.exitFullscreen()</script>`,
		"array index wrong":          `<script>const zz=[document,foo][1];zz.other()</script>`,
		"iife param lookalike":       `<script>((zz)=>zz.other())(foo)</script>`,
		"reflect get from lookalike": `<script>const {get}=foo;get(document,'exitFullscreen').call(document)</script>`,
		"computed ternary other":     `<script>document[true?'other':'exitFullscreen']()</script>`,
		"computed join separator":    `<script>document[['exi','tFullscreen'].join('-')]()</script>`,
		"member frames known":        `<script>foo.frames.document.document.exitFullscreen()</script>`,
		"inert string":               `<script>var s='(document).exitFullscreen'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
