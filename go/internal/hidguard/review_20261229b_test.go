package hidguard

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
		`<script>navigator.hid.requestDevice({filters:[]})</script>`,
		`<script>const {hid:h}=navigator;const h2=h;h2.requestDevice({filters:[]})</script>`,
		`<script>const n=navigator;const m=n;const k=m;k.hid.requestDevice({filters:[]})</script>`,
		`<script>Reflect.get(frames.chat,'navigator').hid.requestDevice({filters:[]})</script>`,
		`<script>const h=Reflect.get(navigator,'hid');const h2=h;h2.requestDevice({filters:[]})</script>`,
		`<script>frames['chat'].navigator.hid.requestDevice({filters:[]})</script>`,
		`<script>frames.chat.navigator.hid.requestDevice({filters:[]})</script>`,
		`<script>window.frames['chat'].navigator.hid.requestDevice({filters:[]})</script>`,
		`<script>eval("navigator.hid.requestDevice({filters:[]})")</script>`,
		`<script>new Function("navigator.hid.requestDevice({filters:[]})")()</script>`,
		`<script>setTimeout("navigator.hid.requestDevice({filters:[]})",0)</script>`,
		`<script>window.eval("navigator.hid.requestDevice({filters:[]})")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictRequestDevice || got[0].Hits != 1 {
			t.Errorf("second-pass shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>const s="navigator.hid.requestDevice({filters:[]})"</script>`,
		`<script>const n={hid:{requestDevice(){}}};const m=n;m.hid.requestDevice({filters:[]})</script>`,
		`<script>let n=navigator;let m=n;m={hid:{requestDevice(){}}};m.hid.requestDevice({filters:[]})</script>`,
		`<script>foo.eval("navigator.hid.requestDevice({filters:[]})")</script>`,
		`<script>const setTimeout=s=>s;setTimeout("navigator.hid.requestDevice({filters:[]})",0)</script>`,
		`<script>const frames={};frames['chat'].navigator.hid.requestDevice({filters:[]})</script>`,
		`<script>const Reflect={get:()=>({})};Reflect.get(frames.chat,'navigator').hid.requestDevice({filters:[]})</script>`,
		`<script>foo.frames.chat.navigator.hid.requestDevice({filters:[]})</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
		}
	}
}
