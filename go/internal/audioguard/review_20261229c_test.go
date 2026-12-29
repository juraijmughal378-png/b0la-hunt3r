package audioguard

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
		`<script>const [n]=[AudioContext];const [m]=[n];new m()</script>`,
		`<script>const [x,n]=[0,AudioContext];new n()</script>`,
		`<script>const n=(0,AudioContext);new n()</script>`,
		`<script>new (Reflect.get(window,'AudioContext',window))()</script>`,
		`<script>const k='AudioC'+'ontext';new (Reflect.get(window,k))()</script>`,
		`<script>new frames.chat.window.AudioContext()</script>`,
		`<script>(eval)("new AudioContext()")</script>`,
		`<script>new (Function)("new AudioContext()")()</script>`,
		`<script>const s="new AudioContext()";eval(s)</script>`,
		`<script>const s="new AudioContext()";const t=s;setTimeout(t,0)</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictContext || got[0].Hits != 1 {
			t.Errorf("third-pass shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>let [n]=[AudioContext];n=class{};new n()</script>`,
		`<script>const n=(0,class{});new n()</script>`,
		`<script>const Reflect={get:()=>({})};new (Reflect.get(window,'AudioContext',window))()</script>`,
		`<script>let k='AudioContext';k='x';new (Reflect.get(window,k))()</script>`,
		`<script>const frames={chat:{window:{}}};new frames.chat.window.AudioContext()</script>`,
		`<script>const eval=x=>x;(eval)("new AudioContext()")</script>`,
		`<script>let s="new AudioContext()";s="x";eval(s)</script>`,
		`<script>const s="new AudioContext()";const eval=x=>x;eval(s)</script>`,
		`<script>const foo={eval:x=>x};(foo.eval)("new AudioContext()")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
		}
	}
}
