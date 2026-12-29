package broadcastguard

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
		`<script>new BroadcastChannel('x')</script>`,
		`<script>const A=BroadcastChannel;const B=A;new B('x')</script>`,
		`<script>const w=window;const v=w;new v.BroadcastChannel('x')</script>`,
		`<script>const BC=Reflect.get(window,'BroadcastChannel');new BC('x')</script>`,
		`<script>Reflect.construct(Reflect.get(window,'BroadcastChannel'),['x'])</script>`,
		`<script>new frames['chat'].BroadcastChannel('x')</script>`,
		`<script>new frames.chat.BroadcastChannel('x')</script>`,
		`<script>new window.frames['chat'].BroadcastChannel('x')</script>`,
		`<script>eval("new BroadcastChannel('x')")</script>`,
		`<script>new Function("new BroadcastChannel('x')")()</script>`,
		`<script>setTimeout("new BroadcastChannel('x')",0)</script>`,
		`<script>window.eval("new BroadcastChannel('x')")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictChannel || got[0].Hits != 1 {
			t.Errorf("second-pass shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>const s="new BroadcastChannel('x')"</script>`,
		`<script>const A=class{};const B=A;new B('x')</script>`,
		`<script>let A=BroadcastChannel;let B=A;B=class{};new B('x')</script>`,
		`<script>foo.eval("new BroadcastChannel('x')")</script>`,
		`<script>const setTimeout=s=>s;setTimeout("new BroadcastChannel('x')",0)</script>`,
		`<script>const frames={};new frames['chat'].BroadcastChannel('x')</script>`,
		`<script>const Reflect={get:()=>({})};const BC=Reflect.get(window,'BroadcastChannel');new BC('x')</script>`,
		`<script>new foo.frames.chat.BroadcastChannel('x')</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
		}
	}
}
