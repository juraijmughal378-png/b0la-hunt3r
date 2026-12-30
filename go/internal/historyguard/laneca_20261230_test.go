package historyguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane CA wave11 (2026-12-30): bind (immediate + preset
// args), eval-string rescan, named frames, const-string
// URL. Each hid a loud URL behind a dynamic/no-url (or
// no) verdict.
func TestLaneCABindEvalNamedFrameConstURL(t *testing.T) {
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
		// bind: immediate, preset args, alias sources, chain.
		`<script>history.pushState.bind(history)({},'',"https://evil.example.test/")</script>`,
		`<script>const p=history.pushState.bind(history,{},'');p("https://evil.example.test/")</script>`,
		`<script>const p=history.pushState.bind(history,{},'',"javascript:x");p()</script>`,
		`<script>const h=history;const p=h.pushState.bind(h,{},'');p("https://evil.example.test/")</script>`,
		`<script>const p=history.pushState;const q=p.bind(history,{},'');q("https://evil.example.test/")</script>`,
		`<script>const p=history.pushState.bind(history,{});const q=p.bind(null,'');q("https://evil.example.test/")</script>`,
		`<script>window.history.replaceState.bind(window.history)({},'',"https://evil.example.test/")</script>`,
		// eval rescan: direct, window, indirect, concat, Function, timer.
		`<script>eval("history.pushState({},'','https://evil.example.test/')")</script>`,
		`<script>window.eval('history.replaceState({},"","javascript:x")')</script>`,
		`<script>(0,eval)("history.pushState({},'','https://evil.example.test/')")</script>`,
		`<script>eval('history.'+'pushState({},\'\',\'https://evil.example.test/\')')</script>`,
		`<script>Function("history.pushState({},'','https://evil.example.test/')")()</script>`,
		`<script>setTimeout("history.pushState({},'','https://evil.example.test/')",0)</script>`,
		// named frames.
		`<script>frames.child.history.pushState({},'',"https://evil.example.test/")</script>`,
		`<script>frames['child'].history.pushState({},'',"https://evil.example.test/")</script>`,
		`<script>window.frames.child.history.replaceState({},'',"javascript:x")</script>`,
		`<script>top.child.history.pushState({},'',"https://evil.example.test/")</script>`,
		`<script>const h=frames.child.history;h.pushState({},'',"https://evil.example.test/")</script>`,
		`<script>const f=frames.child;f.history.pushState({},'',"https://evil.example.test/")</script>`,
		// const-string URL.
		`<script>const u="https://evil.example.test/";history.pushState({},'',u)</script>`,
		`<script>const u='https://'+'evil.example.test/';history.pushState({},'',u)</script>`,
		`<script>const a="https://evil.example.test/";const u=a;history.replaceState({},'',u)</script>`,
		`<script>const u="https://evil.example.test";history.pushState({},'',u+"/x")</script>`,
		`<script>const code="history.pushState({},'','https://evil.example.test/')";eval(code)</script>`,
		`<script>const u="https://evil.example.test/";eval("history.pushState({},'',u)")</script>`,
		`<script>frames.child.grandchild.history.pushState({},'',"https://evil.example.test/")</script>`,
		`<script>const {pushState:p}=frames.child.history;p({},'',"https://evil.example.test/")</script>`,
		`<script>const p=history.pushState.bind(history,{},'');p.call(history,"https://evil.example.test/")</script>`,
		`<script>const p=history.pushState.bind(history,{},'');Reflect.apply(p,history,["https://evil.example.test/"])</script>`,
		// Positive control: already loud.
		`<script>history.pushState({},'',"https://evil.example.test/")</script>`,
		`<script>const p=history.pushState.bind(history);p({},'',"https://evil.example.test/")</script>`,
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
			t.Errorf("want loud for %q, got %+v", body, by)
		}
	}
	// Quiet controls.
	quiet := map[string]string{ // body -> sole verdict
		`<script>const p=history.pushState.bind(history,{},'');p("/next")</script>`:                         VerdictSameOriginURL,
		`<script>eval("history.pushState({},'','/next')")</script>`:                                         VerdictSameOriginURL,
		`<script>frames.child.history.pushState({},'',"/next")</script>`:                                    VerdictSameOriginURL,
		`<script>const u="/next";history.pushState({},'',u)</script>`:                                       VerdictSameOriginURL,
		`<script>let u="https://evil.example.test/";history.pushState({},'',u)</script>`:                    VerdictDynamicURL,
		`<script>history.pushState({},'',u);const u="https://evil.example.test/"</script>`:                  VerdictDynamicURL,
		`<script>const s="history.pushState({},'','https://evil.example.test/')"</script>`:                  "",
		`<script>eval(code)</script>`:                                                                       "",
		`<script>foo.child.history.pushState({},'',"https://evil.example.test/")</script>`:                  "",
		`<script>window.location.history.pushState({},'',"https://evil.example.test/")</script>`:            "",
		`<script>function eval(x){} eval("history.pushState({},"","https://evil.example.test/")")</script>`: "",
		`<script>Function("history.pushState({},'','https://evil.example.test/')")</script>`:                "",
	}
	by := verdicts(`<script>const p=history.pushState.bind(history,{access_token:1},'');p("/next")</script>`)
	if _, ok := by[VerdictSensitiveStateKey]; !ok {
		t.Errorf("bind preset state key missed: %+v", by)
	}
	by = verdicts(`<script>const u="https://evil.example.test/";function f(u){history.pushState({},'',u)}</script>`)
	if e, ok := by[VerdictDynamicURL]; !ok || e.Loud || len(by) != 1 {
		t.Errorf("shadowed const URL: %+v, want dynamic quiet", by)
	}
	for body, want := range quiet {
		by := verdicts(body)
		for _, e := range by {
			if e.Loud {
				t.Errorf("loud FP for %q: %+v", body, by)
			}
		}
		if want == "" {
			if len(by) != 0 {
				t.Errorf("want no entries for %q, got %+v", body, by)
			}
		} else if e, ok := by[want]; !ok || len(by) != 1 || e.Loud {
			t.Errorf("want sole %s for %q, got %+v", want, body, by)
		}
	}
}
