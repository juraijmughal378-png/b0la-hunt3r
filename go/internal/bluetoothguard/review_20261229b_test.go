package bluetoothguard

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
		`<script>navigator.bluetooth.requestDevice({})</script>`,
		`<script>const n=navigator;const m=n;m.bluetooth.requestDevice({})</script>`,
		`<script>const bt=navigator.bluetooth;const b2=bt;b2.requestDevice({})</script>`,
		`<script>Reflect.get(navigator,'bluetooth').requestDevice({})</script>`,
		`<script>Reflect.get(navigator.bluetooth,'requestDevice').call(navigator.bluetooth,{})</script>`,
		`<script>frames['chat'].navigator.bluetooth.requestDevice({})</script>`,
		`<script>frames.chat.navigator.bluetooth.requestDevice({})</script>`,
		`<script>window.frames['chat'].navigator.bluetooth.requestDevice({})</script>`,
		`<script>eval("navigator.bluetooth.requestDevice({})")</script>`,
		`<script>new Function("navigator.bluetooth.requestDevice({})")()</script>`,
		`<script>setTimeout("navigator.bluetooth.requestDevice({})",0)</script>`,
		`<script>window.eval("navigator.bluetooth.requestDevice({})")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictRequestDevice || got[0].Hits != 1 {
			t.Errorf("second-pass shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>const s="navigator.bluetooth.requestDevice({})"</script>`,
		`<script>const n={bluetooth:{requestDevice(){}}};const m=n;m.bluetooth.requestDevice({})</script>`,
		`<script>let n=navigator;let m=n;m={bluetooth:{requestDevice(){}}};m.bluetooth.requestDevice({})</script>`,
		`<script>foo.eval("navigator.bluetooth.requestDevice({})")</script>`,
		`<script>const setTimeout=s=>s;setTimeout("navigator.bluetooth.requestDevice({})",0)</script>`,
		`<script>const frames={};frames['chat'].navigator.bluetooth.requestDevice({})</script>`,
		`<script>const Reflect={get:()=>({})};Reflect.get(navigator,'bluetooth').requestDevice({})</script>`,
		`<script>foo.frames.chat.navigator.bluetooth.requestDevice({})</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
		}
	}
}
