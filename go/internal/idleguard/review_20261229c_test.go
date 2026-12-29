package idleguard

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
		`<script>const [n]=[IdleDetector];const [m]=[n];new m()</script>`,
		`<script>const [x,n]=[0,IdleDetector];new n()</script>`,
		`<script>const n=(0,IdleDetector);new n()</script>`,
		`<script>new (Reflect.get(window,'IdleDetector',window))()</script>`,
		`<script>const k='IdleDe'+'tector';new (Reflect.get(window,k))()</script>`,
		`<script>new frames.chat.window.IdleDetector()</script>`,
		`<script>(eval)("new IdleDetector()")</script>`,
		`<script>new (Function)("new IdleDetector()")()</script>`,
		`<script>const s="new IdleDetector()";eval(s)</script>`,
		`<script>const s="new IdleDetector()";const t=s;setTimeout(t,0)</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictDetector || got[0].Hits != 1 {
			t.Errorf("third-pass shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>let [n]=[IdleDetector];n=class{};new n()</script>`,
		`<script>const n=(0,class{});new n()</script>`,
		`<script>const Reflect={get:()=>({})};new (Reflect.get(window,'IdleDetector',window))()</script>`,
		`<script>let k='IdleDetector';k='x';new (Reflect.get(window,k))()</script>`,
		`<script>const frames={chat:{window:{}}};new frames.chat.window.IdleDetector()</script>`,
		`<script>const eval=x=>x;(eval)("new IdleDetector()")</script>`,
		`<script>let s="new IdleDetector()";s="x";eval(s)</script>`,
		`<script>const s="new IdleDetector()";const eval=x=>x;eval(s)</script>`,
		`<script>const foo={eval:x=>x};(foo.eval)("new IdleDetector()")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
		}
	}
}
