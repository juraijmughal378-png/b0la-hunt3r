package geolocationguard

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
		`<script>navigator.geolocation.getCurrentPosition(f)</script>`,
		`<script>const {geolocation:g}=navigator;const h=g;h.getCurrentPosition(f)</script>`,
		`<script>const n=navigator;const m=n;const k=m;k.geolocation.getCurrentPosition(f)</script>`,
		`<script>Reflect.get(frames.chat,'navigator').geolocation.getCurrentPosition(f)</script>`,
		`<script>const g=Reflect.get(navigator,'geolocation');const h=g;h.getCurrentPosition(f)</script>`,
		`<script>frames['chat'].navigator.geolocation.getCurrentPosition(f)</script>`,
		`<script>frames.chat.navigator.geolocation.getCurrentPosition(f)</script>`,
		`<script>window.frames['chat'].navigator.geolocation.getCurrentPosition(f)</script>`,
		`<script>eval("navigator.geolocation.getCurrentPosition(f)")</script>`,
		`<script>new Function("navigator.geolocation.getCurrentPosition(f)")()</script>`,
		`<script>setTimeout("navigator.geolocation.getCurrentPosition(f)",0)</script>`,
		`<script>window.eval("navigator.geolocation.getCurrentPosition(f)")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictGetPosition || got[0].Hits != 1 {
			t.Errorf("second-pass shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>const s="navigator.geolocation.getCurrentPosition(f)"</script>`,
		`<script>const n={geolocation:{getCurrentPosition(){}}};const m=n;m.geolocation.getCurrentPosition(f)</script>`,
		`<script>let n=navigator;let m=n;m={geolocation:{getCurrentPosition(){}}};m.geolocation.getCurrentPosition(f)</script>`,
		`<script>foo.eval("navigator.geolocation.getCurrentPosition(f)")</script>`,
		`<script>const setTimeout=s=>s;setTimeout("navigator.geolocation.getCurrentPosition(f)",0)</script>`,
		`<script>const frames={};frames['chat'].navigator.geolocation.getCurrentPosition(f)</script>`,
		`<script>const Reflect={get:()=>({})};Reflect.get(frames.chat,'navigator').geolocation.getCurrentPosition(f)</script>`,
		`<script>foo.frames.chat.navigator.geolocation.getCurrentPosition(f)</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
		}
	}
}
