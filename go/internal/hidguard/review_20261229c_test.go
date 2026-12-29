package hidguard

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
		`<script>const [n]=[navigator];const [m]=[n];m.hid.requestDevice({filters:[]})</script>`,
		`<script>const [x,n]=[0,navigator];n.hid.requestDevice({filters:[]})</script>`,
		`<script>const n=(0,navigator);n.hid.requestDevice({filters:[]})</script>`,
		`<script>Reflect.get(navigator,'hid',navigator).requestDevice({filters:[]})</script>`,
		`<script>const k='h'+'id';Reflect.get(navigator,k).requestDevice({filters:[]})</script>`,
		`<script>frames.chat.window.navigator.hid.requestDevice({filters:[]})</script>`,
		`<script>(eval)("navigator.hid.requestDevice({filters:[]})")</script>`,
		`<script>new (Function)("navigator.hid.requestDevice({filters:[]})")()</script>`,
		`<script>const s="navigator.hid.requestDevice({filters:[]})";eval(s)</script>`,
		`<script>const s="navigator.hid.requestDevice({filters:[]})";const t=s;setTimeout(t,0)</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictRequestDevice || got[0].Hits != 1 {
			t.Errorf("third-pass shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>let [n]=[navigator];n={};n.hid.requestDevice({filters:[]})</script>`,
		`<script>const n=(0,{});n.hid.requestDevice({filters:[]})</script>`,
		`<script>const Reflect={get:()=>({})};Reflect.get(navigator,'hid',navigator).requestDevice({filters:[]})</script>`,
		`<script>let k='hid';k='x';Reflect.get(navigator,k).requestDevice({filters:[]})</script>`,
		`<script>const frames={chat:{window:{}}};frames.chat.window.navigator.hid.requestDevice({filters:[]})</script>`,
		`<script>const eval=x=>x;(eval)("navigator.hid.requestDevice({filters:[]})")</script>`,
		`<script>let s="navigator.hid.requestDevice({filters:[]})";s="x";eval(s)</script>`,
		`<script>const s="navigator.hid.requestDevice({filters:[]})";const eval=x=>x;eval(s)</script>`,
		`<script>const foo={eval:x=>x};(foo.eval)("navigator.hid.requestDevice({filters:[]})")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
		}
	}
}
