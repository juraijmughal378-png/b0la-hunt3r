package contactsguard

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
		`<script>const [n]=[navigator];const [m]=[n];m.contacts.select(['name'])</script>`,
		`<script>const [x,n]=[0,navigator];n.contacts.select(['name'])</script>`,
		`<script>const n=(0,navigator);n.contacts.select(['name'])</script>`,
		`<script>Reflect.get(navigator,'contacts',navigator).select(['name'])</script>`,
		`<script>const k='cont'+'acts';Reflect.get(navigator,k).select(['name'])</script>`,
		`<script>frames.chat.window.navigator.contacts.select(['name'])</script>`,
		`<script>(eval)("navigator.contacts.select(['name'])")</script>`,
		`<script>new (Function)("navigator.contacts.select(['name'])")()</script>`,
		`<script>const s="navigator.contacts.select(['name'])";eval(s)</script>`,
		`<script>const s="navigator.contacts.select(['name'])";const t=s;setTimeout(t,0)</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictSelect || got[0].Hits != 1 {
			t.Errorf("third-pass shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>let [n]=[navigator];n={};n.contacts.select(['name'])</script>`,
		`<script>const n=(0,{});n.contacts.select(['name'])</script>`,
		`<script>const Reflect={get:()=>({})};Reflect.get(navigator,'contacts',navigator).select(['name'])</script>`,
		`<script>let k='contacts';k='x';Reflect.get(navigator,k).select(['name'])</script>`,
		`<script>const frames={chat:{window:{}}};frames.chat.window.navigator.contacts.select(['name'])</script>`,
		`<script>const eval=x=>x;(eval)("navigator.contacts.select(['name'])")</script>`,
		`<script>let s="navigator.contacts.select(['name'])";s="x";eval(s)</script>`,
		`<script>const s="navigator.contacts.select(['name'])";const eval=x=>x;eval(s)</script>`,
		`<script>const foo={eval:x=>x};(foo.eval)("navigator.contacts.select(['name'])")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
		}
	}
}
