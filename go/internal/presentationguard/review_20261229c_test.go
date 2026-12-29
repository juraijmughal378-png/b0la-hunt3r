package presentationguard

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
		"paren ctor":               `<script>new (PresentationRequest)(['https://app.example.test/r'])</script>`,
		"comma ctor":               `<script>new (0,PresentationRequest)(['https://app.example.test/r'])</script>`,
		"assign expr ctor":         `<script>new (zz=PresentationRequest)(['https://app.example.test/r'])</script>`,
		"array index alias":        `<script>const zz=[foo,PresentationRequest][1];new zz(['https://app.example.test/r'])</script>`,
		"object prop alias":        `<script>const oo={zz:PresentationRequest};new oo.zz(['https://app.example.test/r'])</script>`,
		"object destructure alias": `<script>const oo={zz:PresentationRequest};const {zz}=oo;new zz(['https://app.example.test/r'])</script>`,
		"iife param":               `<script>((zz)=>new zz(['https://app.example.test/r']))(PresentationRequest)</script>`,
		"iife return":              `<script>new (()=>PresentationRequest)()(['https://app.example.test/r'])</script>`,
		"reflect destructure get":  `<script>const {get}=Reflect;new (get(window,'PresentationRequest'))(['https://app.example.test/r'])</script>`,
		"reflect nested":           `<script>new (Reflect.get(Reflect.get(window,'window'),'PresentationRequest'))(['https://app.example.test/r'])</script>`,
		"computed ternary":         `<script>new window[true?'PresentationRequest':'Other'](['https://app.example.test/r'])</script>`,
		"computed join":            `<script>new window[['Pres','entationRequest'].join('')](['https://app.example.test/r'])</script>`,
		"computed concat method":   `<script>new window['Pres'.concat('entationRequest')](['https://app.example.test/r'])</script>`,
		"computed String":          `<script>new window[String('PresentationRequest')](['https://app.example.test/r'])</script>`,
		"key destructure":          `<script>const {kk}={kk:'PresentationRequest'};new window[kk](['https://app.example.test/r'])</script>`,
		"key array destructure":    `<script>const [kk]=['PresentationRequest'];new window[kk](['https://app.example.test/r'])</script>`,
		"reflect frames get":       `<script>new (Reflect.get(window.frames,'cast').PresentationRequest)(['https://app.example.test/r'])</script>`,
		"named frame known name":   `<script>new frames.PresentationRequest.PresentationRequest(['https://app.example.test/r'])</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"object prop lookalike":      `<script>const oo={zz:foo};new oo.zz(['https://app.example.test/r'])</script>`,
		"object mutated":             `<script>const oo={zz:PresentationRequest};oo.zz=foo;new oo.zz(['https://app.example.test/r'])</script>`,
		"array index wrong":          `<script>const zz=[PresentationRequest,foo][1];new zz(['https://app.example.test/r'])</script>`,
		"iife param lookalike":       `<script>((zz)=>new zz(['https://app.example.test/r']))(foo)</script>`,
		"reflect get from lookalike": `<script>const {get}=foo;new (get(window,'PresentationRequest'))(['https://app.example.test/r'])</script>`,
		"computed ternary other":     `<script>new window[true?'Other':'PresentationRequest'](['https://app.example.test/r'])</script>`,
		"computed join separator":    `<script>new window[['Pres','entationRequest'].join('-')](['https://app.example.test/r'])</script>`,
		"member frames known":        `<script>new foo.frames.PresentationRequest.PresentationRequest(['https://app.example.test/r'])</script>`,
		"inert string":               `<script>var s='new (PresentationRequest)'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
