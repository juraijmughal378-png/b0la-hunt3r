package displaymediaguard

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
		`<script>navigator.mediaDevices.getDisplayMedia()</script>`,
		`<script>const n=navigator;const m=n;m.mediaDevices.getDisplayMedia()</script>`,
		`<script>const md=navigator.mediaDevices;const d2=md;d2.getDisplayMedia()</script>`,
		`<script>Reflect.get(navigator,'mediaDevices').getDisplayMedia()</script>`,
		`<script>Reflect.get(navigator.mediaDevices,'getDisplayMedia').call(navigator.mediaDevices)</script>`,
		`<script>frames['chat'].navigator.mediaDevices.getDisplayMedia()</script>`,
		`<script>frames.chat.navigator.mediaDevices.getDisplayMedia()</script>`,
		`<script>window.frames['chat'].navigator.mediaDevices.getDisplayMedia()</script>`,
		`<script>eval("navigator.mediaDevices.getDisplayMedia()")</script>`,
		`<script>new Function("navigator.mediaDevices.getDisplayMedia()")()</script>`,
		`<script>setTimeout("navigator.mediaDevices.getDisplayMedia()",0)</script>`,
		`<script>window.eval("navigator.mediaDevices.getDisplayMedia()")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictCapture || got[0].Hits != 1 {
			t.Errorf("second-pass shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>const s="navigator.mediaDevices.getDisplayMedia()"</script>`,
		`<script>const n={mediaDevices:{getDisplayMedia(){}}};const m=n;m.mediaDevices.getDisplayMedia()</script>`,
		`<script>let n=navigator;let m=n;m={mediaDevices:{getDisplayMedia(){}}};m.mediaDevices.getDisplayMedia()</script>`,
		`<script>foo.eval("navigator.mediaDevices.getDisplayMedia()")</script>`,
		`<script>const setTimeout=s=>s;setTimeout("navigator.mediaDevices.getDisplayMedia()",0)</script>`,
		`<script>const frames={};frames['chat'].navigator.mediaDevices.getDisplayMedia()</script>`,
		`<script>const Reflect={get:()=>({})};Reflect.get(navigator,'mediaDevices').getDisplayMedia()</script>`,
		`<script>foo.frames.chat.navigator.mediaDevices.getDisplayMedia()</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
		}
	}
}
