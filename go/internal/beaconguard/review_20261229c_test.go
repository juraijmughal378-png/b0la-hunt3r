package beaconguard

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
		`<script>const [n]=[navigator];const [m]=[n];m.sendBeacon('/x')</script>`,
		`<script>const [x,n]=[0,navigator];n.sendBeacon('/x')</script>`,
		`<script>const n=(0,navigator);n.sendBeacon('/x')</script>`,
		`<script>Reflect.get(navigator,'sendBeacon',navigator).call(navigator,'/x')</script>`,
		`<script>const k='sendB'+'eacon';Reflect.get(navigator,k).call(navigator,'/x')</script>`,
		`<script>frames.chat.window.navigator.sendBeacon('/x')</script>`,
		`<script>(eval)("navigator.sendBeacon('/x')")</script>`,
		`<script>new (Function)("navigator.sendBeacon('/x')")()</script>`,
		`<script>const s="navigator.sendBeacon('/x')";eval(s)</script>`,
		`<script>const s="navigator.sendBeacon('/x')";const t=s;setTimeout(t,0)</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictSameOrigin || got[0].Hits != 1 {
			t.Errorf("third-pass shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>let [n]=[navigator];n={};n.sendBeacon('/x')</script>`,
		`<script>const n=(0,{});n.sendBeacon('/x')</script>`,
		`<script>const Reflect={get:()=>({})};Reflect.get(navigator,'sendBeacon',navigator).call(navigator,'/x')</script>`,
		`<script>let k='sendBeacon';k='x';Reflect.get(navigator,k).call(navigator,'/x')</script>`,
		`<script>const frames={chat:{window:{}}};frames.chat.window.navigator.sendBeacon('/x')</script>`,
		`<script>const eval=x=>x;(eval)("navigator.sendBeacon('/x')")</script>`,
		`<script>let s="navigator.sendBeacon('/x')";s="x";eval(s)</script>`,
		`<script>const s="navigator.sendBeacon('/x')";const eval=x=>x;eval(s)</script>`,
		`<script>const foo={eval:x=>x};(foo.eval)("navigator.sendBeacon('/x')")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
		}
	}
}
