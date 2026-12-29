package contactsguard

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
		`<script>navigator.contacts.select(['name'])</script>`,
		`<script>const n=navigator;const m=n;m.contacts.select(['name'])</script>`,
		`<script>const c=navigator.contacts;const d=c;d.select(['name'])</script>`,
		`<script>Reflect.get(navigator,'contacts').select(['name'])</script>`,
		`<script>Reflect.get(navigator.contacts,'select').call(navigator.contacts,['name'])</script>`,
		`<script>frames['chat'].navigator.contacts.select(['name'])</script>`,
		`<script>frames.chat.navigator.contacts.select(['name'])</script>`,
		`<script>window.frames['chat'].navigator.contacts.select(['name'])</script>`,
		`<script>eval("navigator.contacts.select(['name'])")</script>`,
		`<script>new Function("navigator.contacts.select(['name'])")()</script>`,
		`<script>setTimeout("navigator.contacts.select(['name'])",0)</script>`,
		`<script>window.eval("navigator.contacts.select(['name'])")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictSelect || got[0].Hits != 1 {
			t.Errorf("second-pass shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>const s="navigator.contacts.select(['name'])"</script>`,
		`<script>const n={contacts:{select(){}}};const m=n;m.contacts.select(['name'])</script>`,
		`<script>let n=navigator;let m=n;m={contacts:{select(){}}};m.contacts.select(['name'])</script>`,
		`<script>foo.eval("navigator.contacts.select(['name'])")</script>`,
		`<script>const setTimeout=s=>s;setTimeout("navigator.contacts.select(['name'])",0)</script>`,
		`<script>const frames={};frames['chat'].navigator.contacts.select(['name'])</script>`,
		`<script>const Reflect={get:()=>({})};Reflect.get(navigator,'contacts').select(['name'])</script>`,
		`<script>foo.frames.chat.navigator.contacts.select(['name'])</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
		}
	}
}
