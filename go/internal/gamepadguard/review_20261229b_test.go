package gamepadguard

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
		`<script>navigator.getGamepads()</script>`,
		`<script>const n=navigator;const m=n;m.getGamepads()</script>`,
		`<script>const gp=navigator.getGamepads;const h=gp;h.call(navigator)</script>`,
		`<script>Reflect.get(navigator,'getGamepads').call(navigator)</script>`,
		`<script>const gp=window.Reflect.get(navigator,'getGamepads');gp.call(navigator)</script>`,
		`<script>frames['chat'].navigator.getGamepads()</script>`,
		`<script>frames.chat.navigator.getGamepads()</script>`,
		`<script>window.frames['chat'].navigator.getGamepads()</script>`,
		`<script>eval("navigator.getGamepads()")</script>`,
		`<script>new Function("navigator.getGamepads()")()</script>`,
		`<script>setTimeout("navigator.getGamepads()",0)</script>`,
		`<script>window.eval("navigator.getGamepads()")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictGetGamepads || got[0].Hits != 1 {
			t.Errorf("second-pass shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>const s="navigator.getGamepads()"</script>`,
		`<script>const n={getGamepads(){}};const m=n;m.getGamepads()</script>`,
		`<script>let n=navigator;let m=n;m={getGamepads(){}};m.getGamepads()</script>`,
		`<script>foo.eval("navigator.getGamepads()")</script>`,
		`<script>const setTimeout=s=>s;setTimeout("navigator.getGamepads()",0)</script>`,
		`<script>const frames={};frames['chat'].navigator.getGamepads()</script>`,
		`<script>const Reflect={get:()=>({})};Reflect.get(navigator,'getGamepads').call(navigator)</script>`,
		`<script>foo.frames.chat.navigator.getGamepads()</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
		}
	}
}
