package cachestorageguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-30 wave4: container/identity alias
// wrappers ([root][0], duplicate-key object literal,
// IIFE return, constant ternary, Object(root), empty-
// handler Proxy), assignment-form aliases (let-assign,
// implicit global, window property), logical/default
// aliases and indirect string-eval (Reflect.apply(eval),
// eval.call, Function.call, eval(s+""), eval(`${s}`),
// Reflect['get']) execute the same platform call as the
// direct spelling (first case, the positive control), so
// they inventory the same; shadowed, reassigned or
// wrong-branch spellings stay inert.
func TestReview20261230Wave4AliasReflectStringEval(t *testing.T) {
	for _, body := range []string{
		"<script>caches.open('v1')</script>",
		"<script>const zzq=[caches][0];zzq.open('v1')</script>",
		"<script>const zzq={x:0,x:caches}.x;zzq.open('v1')</script>",
		"<script>const zzq=(()=>caches)();zzq.open('v1')</script>",
		"<script>const zzq=true?caches:null;zzq.open('v1')</script>",
		"<script>const zzq=false?null:caches;zzq.open('v1')</script>",
		"<script>const zzq=Object(caches);zzq.open('v1')</script>",
		"<script>const zzq=new Proxy(caches,{});zzq.open('v1')</script>",
		"<script>let zzq;zzq=caches;zzq.open('v1')</script>",
		"<script>zzq=caches;zzq.open('v1')</script>",
		"<script>window.zzq=caches;zzq.open('v1')</script>",
		"<script>const zzq=caches||null;zzq.open('v1')</script>",
		"<script>const zzq=caches??null;zzq.open('v1')</script>",
		"<script>const [zzq=caches]=[];zzq.open('v1')</script>",
		"<script>Reflect.apply(eval,null,[\"caches.open('v1')\"])</script>",
		"<script>eval.call(null,\"caches.open('v1')\")</script>",
		"<script>Function.call(null,\"caches.open('v1')\")()</script>",
		"<script>const s=\"caches.open('v1')\";eval(s+\"\")</script>",
		"<script>const s=\"caches.open('v1')\";eval(`${s}`)</script>",
		"<script>const zzq=Reflect['get'](window,'caches');zzq.open('v1')</script>",
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		found := false
		for _, e := range got {
			if e.Verdict == VerdictOpen && e.Hits == 1 {
				found = true
			}
		}
		if !found {
			t.Errorf("wave4 shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		"<script>const Object=x=>({});const zzq=Object(caches);zzq.open('v1')</script>",
		"<script>const Proxy=class{};const zzq=new Proxy(caches,{});zzq.open('v1')</script>",
		"<script>let zzq=[caches][0];zzq={};zzq.open('v1')</script>",
		"<script>const zzq=true?null:caches;zzq.open('v1')</script>",
		"<script>const zzq={x:caches}.y;zzq.open('v1')</script>",
		"<script>const Reflect={apply:()=>{}};Reflect.apply(eval,null,[\"caches.open('v1')\"])</script>",
		"<script>const eval=x=>x;eval.call(null,\"caches.open('v1')\")</script>",
		"<script>let s=\"caches.open('v1')\";s=\"x\";eval(s+\"\")</script>",
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		for _, e := range got {
			if e.Verdict == VerdictOpen {
				t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
			}
		}
	}
}
