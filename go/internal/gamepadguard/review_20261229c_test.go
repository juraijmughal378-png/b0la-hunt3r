package gamepadguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 third pass: array-destructured and
// sequence-expression alias chains, Reflect.get with a
// receiver argument or a string-variable key, a named
// frame reached through its window, parenthesised
// string-eval callees and a string-variable eval body
// execute the same platform call as the direct spelling,
// so they inventory the same; shadowed, reassigned or
// lookalike spellings stay inert.
func TestReview20261229cAliasReflectNamedFrameStringEval(t *testing.T) {
	for _, body := range []string{
		`<script>const [n]=[navigator];const [m]=[n];m.getGamepads()</script>`,
		`<script>const [x,n]=[0,navigator];n.getGamepads()</script>`,
		`<script>const n=(0,navigator);n.getGamepads()</script>`,
		`<script>Reflect.get(navigator,'getGamepads',navigator).call(navigator)</script>`,
		`<script>const k='getGa'+'mepads';Reflect.get(navigator,k).call(navigator)</script>`,
		`<script>frames.chat.window.navigator.getGamepads()</script>`,
		`<script>(eval)("navigator.getGamepads()")</script>`,
		`<script>new (Function)("navigator.getGamepads()")()</script>`,
		`<script>const s="navigator.getGamepads()";eval(s)</script>`,
		`<script>const s="navigator.getGamepads()";const t=s;setTimeout(t,0)</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictGetGamepads || got[0].Hits != 1 {
			t.Errorf("third-pass shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>let [n]=[navigator];n={};n.getGamepads()</script>`,
		`<script>const n=(0,{});n.getGamepads()</script>`,
		`<script>const Reflect={get:()=>({})};Reflect.get(navigator,'getGamepads',navigator).call(navigator)</script>`,
		`<script>let k='getGamepads';k='x';Reflect.get(navigator,k).call(navigator)</script>`,
		`<script>const frames={chat:{window:{}}};frames.chat.window.navigator.getGamepads()</script>`,
		`<script>const eval=x=>x;(eval)("navigator.getGamepads()")</script>`,
		`<script>let s="navigator.getGamepads()";s="x";eval(s)</script>`,
		`<script>const s="navigator.getGamepads()";const eval=x=>x;eval(s)</script>`,
		`<script>const foo={eval:x=>x};(foo.eval)("navigator.getGamepads()")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
		}
	}
}
