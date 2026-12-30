package historyguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane BW wave10 (2026-12-30): effective argument lists.
// Function.prototype.apply carries the real arguments in
// its second argument (Reflect.apply in its third), and
// a spread array literal expands in place; both were
// judged no-url, hiding a loud cross-origin URL (and the
// state keys riding in the same list).
func TestLaneBWApplyAndSpreadArgLists(t *testing.T) {
	verdicts := func(body string) map[string]Entry {
		out := map[string]Entry{}
		for _, e := range Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/x", ResponseBody: body,
		}}) {
			out[e.Verdict] = e
		}
		return out
	}
	loud := []string{
		`<script>history.pushState.apply(history,[{},'',"https://evil.example.test/"])</script>`,
		`<script>history.replaceState.apply(history,[{},'',"javascript:x"])</script>`,
		`<script>const p=history.pushState;p.apply(history,[{},'',"https://evil.example.test/"])</script>`,
		`<script>const h=history;h.pushState.apply(h,[{},'',"https://evil.example.test/"])</script>`,
		`<script>history.pushState(...[{},'',"https://evil.example.test/"])</script>`,
		`<script>history.pushState({},'',...["https://evil.example.test/"])</script>`,
		// Positive controls: forms that already judged loud.
		`<script>history.pushState({},'',"https://evil.example.test/")</script>`,
		`<script>Reflect.apply(history.pushState,history,[{},'',"https://evil.example.test/"])</script>`,
	}
	for _, body := range loud {
		by := verdicts(body)
		found := false
		for _, e := range by {
			if e.Loud {
				found = true
			}
		}
		if !found {
			t.Errorf("want a loud verdict for %q, got %+v", body, by)
		}
		if _, ok := by[VerdictNoURL]; ok {
			t.Errorf("no-url misjudgement for %q: %+v", body, by)
		}
	}
	// State keys inside the effective list are inventoried.
	by := verdicts(`<script>history.pushState.apply(history,[{access_token:1},'',"/next"])</script>`)
	if _, ok := by[VerdictSensitiveStateKey]; !ok {
		t.Errorf("apply state key missed: %+v", by)
	}
	by = verdicts(`<script>history.pushState(...[{access_token:1},'',"/next"])</script>`)
	if _, ok := by[VerdictSensitiveStateKey]; !ok {
		t.Errorf("spread state key missed: %+v", by)
	}
	// Quiet controls: same-origin effective lists stay
	// quiet, a non-literal argument list is dynamic (not
	// no-url, never loud), and apply with no list is
	// genuinely no-url.
	by = verdicts(`<script>history.pushState.apply(history,[{},'',"/next"])</script>`)
	if e, ok := by[VerdictSameOriginURL]; !ok || e.Loud || len(by) != 1 {
		t.Errorf("same-origin apply: %+v", by)
	}
	by = verdicts(`<script>history.pushState(...[{},'',"/next"])</script>`)
	if e, ok := by[VerdictSameOriginURL]; !ok || e.Loud || len(by) != 1 {
		t.Errorf("same-origin spread: %+v", by)
	}
	for _, body := range []string{
		`<script>history.pushState.apply(history,args)</script>`,
		`<script>history.pushState(...args)</script>`,
	} {
		by = verdicts(body)
		if e, ok := by[VerdictDynamicURL]; !ok || e.Loud || len(by) != 1 {
			t.Errorf("non-literal arg list %q: %+v, want dynamic quiet", body, by)
		}
	}
	by = verdicts(`<script>history.pushState.apply(history)</script>`)
	if e, ok := by[VerdictNoURL]; !ok || e.Loud || len(by) != 1 {
		t.Errorf("apply without list: %+v, want no-url quiet", by)
	}
}
