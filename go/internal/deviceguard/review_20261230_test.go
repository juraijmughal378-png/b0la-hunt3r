package deviceguard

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
		"<script>navigator.usb.requestDevice({filters:[]})</script>",
		"<script>const zzq=[navigator][0];zzq.usb.requestDevice({filters:[]})</script>",
		"<script>const zzq={x:0,x:navigator}.x;zzq.usb.requestDevice({filters:[]})</script>",
		"<script>const zzq=(()=>navigator)();zzq.usb.requestDevice({filters:[]})</script>",
		"<script>const zzq=true?navigator:null;zzq.usb.requestDevice({filters:[]})</script>",
		"<script>const zzq=false?null:navigator;zzq.usb.requestDevice({filters:[]})</script>",
		"<script>const zzq=Object(navigator);zzq.usb.requestDevice({filters:[]})</script>",
		"<script>const zzq=new Proxy(navigator,{});zzq.usb.requestDevice({filters:[]})</script>",
		"<script>let zzq;zzq=navigator;zzq.usb.requestDevice({filters:[]})</script>",
		"<script>zzq=navigator;zzq.usb.requestDevice({filters:[]})</script>",
		"<script>window.zzq=navigator;zzq.usb.requestDevice({filters:[]})</script>",
		"<script>const zzq=navigator||null;zzq.usb.requestDevice({filters:[]})</script>",
		"<script>const zzq=navigator??null;zzq.usb.requestDevice({filters:[]})</script>",
		"<script>const [zzq=navigator]=[];zzq.usb.requestDevice({filters:[]})</script>",
		"<script>Reflect.apply(eval,null,[\"navigator.usb.requestDevice({filters:[]})\"])</script>",
		"<script>eval.call(null,\"navigator.usb.requestDevice({filters:[]})\")</script>",
		"<script>Function.call(null,\"navigator.usb.requestDevice({filters:[]})\")()</script>",
		"<script>const s=\"navigator.usb.requestDevice({filters:[]})\";eval(s+\"\")</script>",
		"<script>const s=\"navigator.usb.requestDevice({filters:[]})\";eval(`${s}`)</script>",
		"<script>const zzq=Reflect['get'](window,'navigator');zzq.usb.requestDevice({filters:[]})</script>",
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		found := false
		for _, e := range got {
			if e.Verdict == VerdictPowerfulAPI && e.Hits == 1 {
				found = true
			}
		}
		if !found {
			t.Errorf("wave4 shape missed/double-counted: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		"<script>const Object=x=>({});const zzq=Object(navigator);zzq.usb.requestDevice({filters:[]})</script>",
		"<script>const Proxy=class{};const zzq=new Proxy(navigator,{});zzq.usb.requestDevice({filters:[]})</script>",
		"<script>let zzq=[navigator][0];zzq={};zzq.usb.requestDevice({filters:[]})</script>",
		"<script>const zzq=true?null:navigator;zzq.usb.requestDevice({filters:[]})</script>",
		"<script>const zzq={x:navigator}.y;zzq.usb.requestDevice({filters:[]})</script>",
		"<script>const Reflect={apply:()=>{}};Reflect.apply(eval,null,[\"navigator.usb.requestDevice({filters:[]})\"])</script>",
		"<script>const eval=x=>x;eval.call(null,\"navigator.usb.requestDevice({filters:[]})\")</script>",
		"<script>let s=\"navigator.usb.requestDevice({filters:[]})\";s=\"x\";eval(s+\"\")</script>",
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		for _, e := range got {
			if e.Verdict == VerdictPowerfulAPI {
				t.Errorf("lookalike/shadowed shape counted: %s -> %+v", body, got)
			}
		}
	}
}
