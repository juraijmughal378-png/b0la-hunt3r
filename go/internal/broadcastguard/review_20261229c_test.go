package broadcastguard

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
		`<script>const [n]=[BroadcastChannel];const [m]=[n];new m('x')</script>`,
		`<script>const [x,n]=[0,BroadcastChannel];new n('x')</script>`,
		`<script>const n=(0,BroadcastChannel);new n('x')</script>`,
		`<script>new (Reflect.get(window,'BroadcastChannel',window))('x')</script>`,
		`<script>const k='Broadcas'+'tChannel';new (Reflect.get(window,k))('x')</script>`,
		`<script>new frames.chat.window.BroadcastChannel('x')</script>`,
		`<script>(eval)("new BroadcastChannel('x')")</script>`,
		`<script>new (Function)("new BroadcastChannel('x')")()</script>`,
		`<script>const s="new BroadcastChannel('x')";eval(s)</script>`,
		`<script>const s="new BroadcastChannel('x')";const t=s;setTimeout(t,0)</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictChannel || got[0].Hits != 1 {
			t.Errorf("third-pass shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>let [n]=[BroadcastChannel];n=class{};new n('x')</script>`,
		`<script>const n=(0,class{});new n('x')</script>`,
		`<script>const Reflect={get:()=>({})};new (Reflect.get(window,'BroadcastChannel',window))('x')</script>`,
		`<script>let k='BroadcastChannel';k='x';new (Reflect.get(window,k))('x')</script>`,
		`<script>const frames={chat:{window:{}}};new frames.chat.window.BroadcastChannel('x')</script>`,
		`<script>const eval=x=>x;(eval)("new BroadcastChannel('x')")</script>`,
		`<script>let s="new BroadcastChannel('x')";s="x";eval(s)</script>`,
		`<script>const s="new BroadcastChannel('x')";const eval=x=>x;eval(s)</script>`,
		`<script>const foo={eval:x=>x};(foo.eval)("new BroadcastChannel('x')")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
		}
	}
}
