package batteryguard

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
		`<script>const [n]=[navigator];const [m]=[n];m.getBattery()</script>`,
		`<script>const [x,n]=[0,navigator];n.getBattery()</script>`,
		`<script>const n=(0,navigator);n.getBattery()</script>`,
		`<script>Reflect.get(navigator,'getBattery',navigator).call(navigator)</script>`,
		`<script>const k='getBa'+'ttery';Reflect.get(navigator,k).call(navigator)</script>`,
		`<script>frames.chat.window.navigator.getBattery()</script>`,
		`<script>(eval)("navigator.getBattery()")</script>`,
		`<script>new (Function)("navigator.getBattery()")()</script>`,
		`<script>const s="navigator.getBattery()";eval(s)</script>`,
		`<script>const s="navigator.getBattery()";const t=s;setTimeout(t,0)</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictGetBattery || got[0].Hits != 1 {
			t.Errorf("third-pass shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>let [n]=[navigator];n={};n.getBattery()</script>`,
		`<script>const n=(0,{});n.getBattery()</script>`,
		`<script>const Reflect={get:()=>({})};Reflect.get(navigator,'getBattery',navigator).call(navigator)</script>`,
		`<script>let k='getBattery';k='x';Reflect.get(navigator,k).call(navigator)</script>`,
		`<script>const frames={chat:{window:{}}};frames.chat.window.navigator.getBattery()</script>`,
		`<script>const eval=x=>x;(eval)("navigator.getBattery()")</script>`,
		`<script>let s="navigator.getBattery()";s="x";eval(s)</script>`,
		`<script>const s="navigator.getBattery()";const eval=x=>x;eval(s)</script>`,
		`<script>const foo={eval:x=>x};(foo.eval)("navigator.getBattery()")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
		}
	}
}
