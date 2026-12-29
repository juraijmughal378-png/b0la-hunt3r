package audioguard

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
		`<script>new AudioContext()</script>`,
		`<script>const w=window;const v=w;new v.AudioContext()</script>`,
		`<script>const A=AudioContext;const B=A;const C=B;new C()</script>`,
		`<script>const AC=Reflect.get(window,'Audio'+'Context');new AC()</script>`,
		`<script>new (Reflect.get(top,'AudioContext'))()</script>`,
		`<script>new frames['chat'].AudioContext()</script>`,
		`<script>new frames.chat.AudioContext()</script>`,
		`<script>new window.frames['chat'].AudioContext()</script>`,
		`<script>eval("new AudioContext()")</script>`,
		`<script>new Function("new AudioContext()")()</script>`,
		`<script>setTimeout("new AudioContext()",0)</script>`,
		`<script>window.eval("new AudioContext()")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictContext || got[0].Hits != 1 {
			t.Errorf("second-pass shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>const s="new AudioContext()"</script>`,
		`<script>const A=class{};const B=A;new B()</script>`,
		`<script>let A=AudioContext;let B=A;B=class{};new B()</script>`,
		`<script>foo.eval("new AudioContext()")</script>`,
		`<script>const setTimeout=s=>s;setTimeout("new AudioContext()",0)</script>`,
		`<script>const frames={};new frames['chat'].AudioContext()</script>`,
		`<script>const Reflect={get:()=>({})};const AC=Reflect.get(window,'Audio'+'Context');new AC()</script>`,
		`<script>new foo.frames.chat.AudioContext()</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
		}
	}
}
