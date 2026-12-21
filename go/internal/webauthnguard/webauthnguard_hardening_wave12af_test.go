package webauthnguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave12 AF: alias copy-from was broken (the assignment
// regex consumed the first RHS character, so d = c read
// the identifier after c and copies never tracked), while
// member/compound spellings kept a destroyed binding
// tracked. Exact copies track; everything else does not.
func TestWave12AFAliasCopyAndRebind(t *testing.T) {
	counts := map[string]string{
		"exact copy":       `<script>const c=navigator.credentials; const d=c; d.create()</script>`,
		"paren copy":       `<script>const c=navigator.credentials; const d=(c); d.create()</script>`,
		"copy chain":       `<script>const c=navigator.credentials; const d=c; const e=d; e.create()</script>`,
		"self assign":      `<script>let c=navigator.credentials; c=c; c.create()</script>`,
		"logical keep":     `<script>let c=navigator.credentials; c||={}; c.create()</script>`,
		"comparison":       `<script>let c=navigator.credentials; c==c; c.create()</script>`,
		"member assign":    `<script>let c=navigator.credentials; const a=[]; a[c]=1; c.create()</script>`,
		"destructure from": `<script>let c; ({credentials:c}=navigator); c.create()</script>`,
		"call form":        `<script>navigator.credentials.create.call(navigator.credentials,{})</script>`,
		"apply form":       `<script>const c=navigator.credentials; c.create.apply(c,[{}])</script>`,
		"bind form":        `<script>navigator.credentials.create.bind(navigator.credentials)()</script>`,
	}
	for name, body := range counts {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictCreate {
			t.Errorf("%s: got %+v, want one create", name, got)
		}
	}
	inert := map[string]string{
		"member copy":       `<script>const c=navigator.credentials; const d=c.create; d.create()</script>`,
		"self member":       `<script>let c=navigator.credentials; c=c.create; c.create()</script>`,
		"compound self":     `<script>let c=navigator.credentials; c+=c; c.create()</script>`,
		"compound other":    `<script>const c=navigator.credentials; let d=c; d+=c; d.create()</script>`,
		"fallback copy":     `<script>const c=navigator.credentials; const d=c||{}; d.create()</script>`,
		"destructure":       `<script>let c=navigator.credentials; ({c}=window); c.create()</script>`,
		"destructure ren":   `<script>let c=navigator.credentials; ({x:c}=window); c.create()</script>`,
		"array destructure": `<script>let c=navigator.credentials; [c]=[{}]; c.create()</script>`,
		"for of rebind":     `<script>let c=navigator.credentials; for(c of [{}]){} c.create()</script>`,
		"for in rebind":     `<script>let c=navigator.credentials; for(c in {}){} c.create()</script>`,
		"postfix inc":       `<script>let c=navigator.credentials; c++; c.create()</script>`,
		"prefix inc":        `<script>let c=navigator.credentials; ++c; c.create()</script>`,
		"callx lookalike":   `<script>navigator.credentials.create.callx(navigator.credentials)</script>`,
	}
	for name, body := range inert {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 0 {
			t.Errorf("%s: got %+v, want inert", name, got)
		}
	}
	// getClientCapabilities through .call keeps its verdict.
	got := Analyze([]models.Exchange{ex("https://app.example.test/x",
		`<script>PublicKeyCredential.getClientCapabilities.call(PublicKeyCredential)</script>`)})
	if len(got) != 1 || got[0].Verdict != VerdictGetClientCapabilities {
		t.Errorf("pkc call form: %+v", got)
	}
}

func TestWave12AFShadowSpellings(t *testing.T) {
	inert := map[string]string{
		"let no init":      `<script>let navigator; navigator.credentials.create()</script>`,
		"var no init":      `<script>var PublicKeyCredential; PublicKeyCredential.getClientCapabilities()</script>`,
		"later declarator": `<script>let a, navigator; navigator.credentials.create()</script>`,
		"for of decl":      `<script>for(const navigator of [{}]){navigator.credentials.create()}</script>`,
		"for in decl":      `<script>for(const PublicKeyCredential in {}){PublicKeyCredential.getClientCapabilities()}</script>`,
		"import as":        `<script>import {x as navigator} from 'm'; navigator.credentials.create()</script>`,
		"import star":      `<script>import * as PublicKeyCredential from 'm'; PublicKeyCredential.getClientCapabilities()</script>`,
		"class method":     `<script>class A{m(navigator){navigator.credentials.create()}}</script>`,
		"object method":    `<script>const o={m(PublicKeyCredential){PublicKeyCredential.getClientCapabilities()}}</script>`,
	}
	for name, body := range inert {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("%s: got %+v, want inert", name, got)
		}
	}
	counts := map[string]string{
		"let from window": `<script>let navigator=window.navigator; navigator.credentials.create()</script>`,
		"if guard":        `<script>if(navigator){navigator.credentials.create()}</script>`,
		"while guard":     `<script>while(navigator){navigator.credentials.create();break}</script>`,
		"for other decl":  `<script>for(const x of [1]){navigator.credentials.create()}</script>`,
	}
	for name, body := range counts {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 1 {
			t.Errorf("%s: got %+v, want one entry", name, got)
		}
	}
}

func TestWave12AFHandlersAndEscapes(t *testing.T) {
	for _, attr := range []string{
		"onpointerrawupdate", "onpagereveal", "onpageswap",
		"oncontentvisibilityautostatechange",
		"onenterpictureinpicture", "onleavepictureinpicture",
		"onscrollsnapchange", "onselectionchange",
		"onselectstart", "onmousewheel", "onbegin", "onfreeze",
	} {
		body := `<div ` + attr + `="navigator.credentials.create()"></div>`
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 1 {
			t.Errorf("%s: got %+v, want one entry", attr, got)
		}
	}
	counts := map[string]string{
		"octal bracket":  `<script>navigator["credentia\154s"].create()</script>`,
		"hex bracket":    `<script>navigator["\x63redentials"].create()</script>`,
		"unicode member": `<script>'PublicKeyCreden\u0074ial' in window</script>`,
		"line continue":  "<script>'PublicKeyCreden\\\ntial' in window</script>",
		"escaped quote":  `<script>const s='it\'s'; navigator.credentials.create()</script>`,
	}
	for name, body := range counts {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 1 {
			t.Errorf("%s: got %+v, want one entry", name, got)
		}
	}
	// Octal escapes are a SyntaxError in template literals:
	// the literal must not pose as the member name.
	body := "<script>navigator[`credentia\\154s`].create()</script>"
	if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
		t.Errorf("template octal: got %+v, want inert", got)
	}
}
