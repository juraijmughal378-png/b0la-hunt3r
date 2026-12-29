package idleguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 second pass: alias chains (a copy of
// a tracked alias), Reflect.get member access, named
// frames (frames.chat / frames['chat'] are child windows
// exactly as frames[0] is) and string-eval shapes
// (eval / Function / setTimeout with a literal body)
// execute the same platform call as the direct spelling,
// so they inventory the same; shadowed or lookalike
// spellings stay inert.
func TestReview20261229bAliasReflectNamedFrameStringEval(t *testing.T) {
	for _, body := range []string{
		`<script>new IdleDetector()</script>`,
		`<script>const w=top;const v=w;new v.IdleDetector()</script>`,
		`<script>const A=IdleDetector;const B=A;const C=B;new C()</script>`,
		`<script>const D=Reflect.get(frames.chat,'IdleDetector');new D()</script>`,
		`<script>new (Reflect.get(window,'Idle'+'Detector'))()</script>`,
		`<script>new frames['chat'].IdleDetector()</script>`,
		`<script>new frames.chat.IdleDetector()</script>`,
		`<script>new window.frames['chat'].IdleDetector()</script>`,
		`<script>eval("new IdleDetector()")</script>`,
		`<script>new Function("new IdleDetector()")()</script>`,
		`<script>setTimeout("new IdleDetector()",0)</script>`,
		`<script>window.eval("new IdleDetector()")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictDetector || got[0].Hits != 1 {
			t.Errorf("second-pass shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>const s="new IdleDetector()"</script>`,
		`<script>const A=class{};const B=A;new B()</script>`,
		`<script>let A=IdleDetector;let B=A;B=class{};new B()</script>`,
		`<script>foo.eval("new IdleDetector()")</script>`,
		`<script>const setTimeout=s=>s;setTimeout("new IdleDetector()",0)</script>`,
		`<script>const frames={};new frames['chat'].IdleDetector()</script>`,
		`<script>const Reflect={get:()=>({})};const D=Reflect.get(frames.chat,'IdleDetector');new D()</script>`,
		`<script>new foo.frames.chat.IdleDetector()</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
		}
	}
}
