package sensorguard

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
			if e.Verdict == VerdictAccelerometer {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"paren ctor":               `<script>new (Accelerometer)()</script>`,
		"comma ctor":               `<script>new (0,Accelerometer)()</script>`,
		"assign expr ctor":         `<script>new (zz=Accelerometer)()</script>`,
		"array index alias":        `<script>const zz=[foo,Accelerometer][1];new zz()</script>`,
		"object prop alias":        `<script>const oo={zz:Accelerometer};new oo.zz()</script>`,
		"object destructure alias": `<script>const oo={zz:Accelerometer};const {zz}=oo;new zz()</script>`,
		"iife param":               `<script>((zz)=>new zz())(Accelerometer)</script>`,
		"iife return":              `<script>new (()=>Accelerometer)()()</script>`,
		"reflect destructure get":  `<script>const {get}=Reflect;new (get(window,'Accelerometer'))()</script>`,
		"reflect nested":           `<script>new (Reflect.get(Reflect.get(window,'window'),'Accelerometer'))()</script>`,
		"computed ternary":         `<script>new window[true?'Accelerometer':'Other']()</script>`,
		"computed join":            `<script>new window[['Acce','lerometer'].join('')]()</script>`,
		"computed concat method":   `<script>new window['Acce'.concat('lerometer')]()</script>`,
		"computed String":          `<script>new window[String('Accelerometer')]()</script>`,
		"key destructure":          `<script>const {kk}={kk:'Accelerometer'};new window[kk]()</script>`,
		"key array destructure":    `<script>const [kk]=['Accelerometer'];new window[kk]()</script>`,
		"reflect frames get":       `<script>new (Reflect.get(window.frames,'cast').Accelerometer)()</script>`,
		"named frame known name":   `<script>new frames.Accelerometer.Accelerometer()</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"object prop lookalike":      `<script>const oo={zz:foo};new oo.zz()</script>`,
		"object mutated":             `<script>const oo={zz:Accelerometer};oo.zz=foo;new oo.zz()</script>`,
		"array index wrong":          `<script>const zz=[Accelerometer,foo][1];new zz()</script>`,
		"iife param lookalike":       `<script>((zz)=>new zz())(foo)</script>`,
		"reflect get from lookalike": `<script>const {get}=foo;new (get(window,'Accelerometer'))()</script>`,
		"computed ternary other":     `<script>new window[true?'Other':'Accelerometer']()</script>`,
		"computed join separator":    `<script>new window[['Acce','lerometer'].join('-')]()</script>`,
		"member frames known":        `<script>new foo.frames.Accelerometer.Accelerometer()</script>`,
		"inert string":               `<script>var s='new (Accelerometer)'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
