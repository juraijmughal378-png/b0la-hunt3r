package usbguard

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
			if e.Verdict == VerdictRequestDevice {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"paren receiver":           `<script>(navigator.usb).requestDevice({filters:[]})</script>`,
		"comma receiver":           `<script>(0,navigator.usb).requestDevice({filters:[]})</script>`,
		"assign expr receiver":     `<script>(zz=navigator.usb).requestDevice({filters:[]})</script>`,
		"array index alias":        `<script>const zz=[foo,navigator.usb][1];zz.requestDevice({filters:[]})</script>`,
		"object prop alias":        `<script>const oo={zz:navigator.usb};oo.zz.requestDevice({filters:[]})</script>`,
		"object destructure alias": `<script>const oo={zz:navigator.usb};const {zz}=oo;zz.requestDevice({filters:[]})</script>`,
		"iife param":               `<script>((zz)=>zz.requestDevice({filters:[]}))(navigator.usb)</script>`,
		"iife return":              `<script>(()=>navigator.usb)().requestDevice({filters:[]})</script>`,
		"reflect destructure get":  `<script>const {get}=Reflect;get(navigator.usb,'requestDevice').call(navigator.usb,{filters:[]})</script>`,
		"reflect nested":           `<script>Reflect.get(Reflect.get(window,'navigator'),'usb').requestDevice({filters:[]})</script>`,
		"computed ternary":         `<script>navigator.usb[true?'requestDevice':'other']({filters:[]})</script>`,
		"computed join":            `<script>navigator.usb[['req','uestDevice'].join('')]({filters:[]})</script>`,
		"computed concat method":   `<script>navigator.usb['req'.concat('uestDevice')]({filters:[]})</script>`,
		"computed String":          `<script>navigator.usb[String('requestDevice')]({filters:[]})</script>`,
		"key destructure":          `<script>const {kk}={kk:'requestDevice'};navigator.usb[kk]({filters:[]})</script>`,
		"key array destructure":    `<script>const [kk]=['requestDevice'];navigator.usb[kk]({filters:[]})</script>`,
		"reflect frames get":       `<script>Reflect.get(window.frames,'cast').navigator.usb.requestDevice({filters:[]})</script>`,
		"named frame known name":   `<script>frames.navigator.navigator.usb.requestDevice({filters:[]})</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"object prop lookalike":      `<script>const oo={zz:foo};oo.zz.requestDevice({filters:[]})</script>`,
		"object mutated":             `<script>const oo={zz:navigator.usb};oo.zz=foo;oo.zz.requestDevice({filters:[]})</script>`,
		"array index wrong":          `<script>const zz=[navigator.usb,foo][1];zz.requestDevice({filters:[]})</script>`,
		"iife param lookalike":       `<script>((zz)=>zz.requestDevice({filters:[]}))(foo)</script>`,
		"reflect get from lookalike": `<script>const {get}=foo;get(navigator.usb,'requestDevice').call(navigator.usb,{filters:[]})</script>`,
		"computed ternary other":     `<script>navigator.usb[true?'other':'requestDevice']({filters:[]})</script>`,
		"computed join separator":    `<script>navigator.usb[['req','uestDevice'].join('-')]({filters:[]})</script>`,
		"member frames known":        `<script>foo.frames.navigator.navigator.usb.requestDevice({filters:[]})</script>`,
		"inert string":               `<script>var s='(navigator.usb).requestDevice'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
