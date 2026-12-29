package beaconguard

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
		`<script>navigator.sendBeacon('/x')</script>`,
		`<script>const n=navigator;const m=n;m.sendBeacon('/x')</script>`,
		`<script>const sb=navigator.sendBeacon;const t=sb;t.call(navigator,'/x')</script>`,
		`<script>Reflect.get(navigator,'sendBeacon').call(navigator,'/x')</script>`,
		`<script>const sb=window.Reflect.get(navigator,'sendBeacon');sb.call(navigator,'/x')</script>`,
		`<script>frames['chat'].navigator.sendBeacon('/x')</script>`,
		`<script>frames.chat.navigator.sendBeacon('/x')</script>`,
		`<script>window.frames['chat'].navigator.sendBeacon('/x')</script>`,
		`<script>eval("navigator.sendBeacon('/x')")</script>`,
		`<script>new Function("navigator.sendBeacon('/x')")()</script>`,
		`<script>setTimeout("navigator.sendBeacon('/x')",0)</script>`,
		`<script>window.eval("navigator.sendBeacon('/x')")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictSameOrigin || got[0].Hits != 1 {
			t.Errorf("second-pass shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>const s="navigator.sendBeacon('/x')"</script>`,
		`<script>const n={sendBeacon(){}};const m=n;m.sendBeacon('/x')</script>`,
		`<script>let n=navigator;let m=n;m={sendBeacon(){}};m.sendBeacon('/x')</script>`,
		`<script>foo.eval("navigator.sendBeacon('/x')")</script>`,
		`<script>const setTimeout=s=>s;setTimeout("navigator.sendBeacon('/x')",0)</script>`,
		`<script>const frames={};frames['chat'].navigator.sendBeacon('/x')</script>`,
		`<script>const Reflect={get:()=>({})};Reflect.get(navigator,'sendBeacon').call(navigator,'/x')</script>`,
		`<script>foo.frames.chat.navigator.sendBeacon('/x')</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
		}
	}
}
