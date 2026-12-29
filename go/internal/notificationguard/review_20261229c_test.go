package notificationguard

import "testing"

// 2026-12-29 third pass: deeper alias spellings --
// window/globalThis indexed frames, multi-declarator
// and comma declarations, destructuring from window
// (renamed, computed-key, nested, parent/frames,
// Reflect.get itself), assignment aliases, double-
// parenthesised aliases, computed members through a
// literal-alias-plus-literal key, and Reflect.get
// reached via call/apply/bind -- execute like the
// plain spelling. Reassigned, foreign, shadowed and
// other-key controls stay quiet.
func TestReview20261229cLive(t *testing.T) {
	if got := review20261229Verdicts("<script>Notification.requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	if got := review20261229Verdicts("<script>window.frames[0].Notification.requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("window frames index missed: %v", got)
	}
	if got := review20261229Verdicts("<script>window.window.Notification.requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("window.window missed: %v", got)
	}
	if got := review20261229Verdicts("<script>globalThis.frames[1].Notification.requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("globalThis frames index missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const A=Notification,B=A;B.requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("multi-decl alias chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const x=1,A=Notification;A.requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("comma decl second missed: %v", got)
	}
	if got := review20261229Verdicts("<script>let x,A=Notification;A.requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("let comma decl missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {Notification:A}=window;A.requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("destructure window missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='Notification';const {[k]:A}=window;A.requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("destructure computed key missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {parent:p}=window;p.Notification.requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("destructure parent missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {frames:f}=window;f.foo.Notification.requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("destructure frames missed: %v", got)
	}
	if got := review20261229Verdicts("<script>let A;A=Notification;A.requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("assignment alias missed: %v", got)
	}
	if got := review20261229Verdicts("<script>A=Notification;A.requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("bare assignment alias missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const A=((Notification));A.requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("double paren alias missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {Notification:{requestPermission:A}}=window;A.call(Notification)</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("nested destructure missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='Noti';window[k+'fication'].requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("computed concat 1 missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='fication';window['Noti'+k].requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("computed concat 2 missed: %v", got)
	}
	if got := review20261229Verdicts("<script>Reflect.get.call(null,window,'Notification').requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("reflect form 1 missed: %v", got)
	}
	if got := review20261229Verdicts("<script>Reflect.get.apply(null,[window,'Notification']).requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("reflect form 2 missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const g=Reflect.get.bind(null);g(window,'Notification').requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("reflect form 3 missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {get:g}=Reflect;g(window,'Notification').requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("reflect form 4 missed: %v", got)
	}
	if got := review20261229Verdicts("<script>let k;k='Notification';window[k].requestPermission()</script>"); got[VerdictRequestPermission] != 1 {
		t.Errorf("key assignment alias missed: %v", got)
	}
}
func TestReview20261229cInert(t *testing.T) {
	if got := review20261229Verdicts("<script>let A;A=Notification;A=foo;A.requestPermission()</script>"); got[VerdictRequestPermission] != 0 {
		t.Errorf("reassigned assignment alias control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>A.requestPermission();A=Notification</script>"); got[VerdictRequestPermission] != 0 {
		t.Errorf("use before assignment control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const {Notification:A}=foo;A.requestPermission()</script>"); got[VerdictRequestPermission] != 0 {
		t.Errorf("foreign destructure control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>foo.window.frames[0].Notification.requestPermission()</script>"); got[VerdictRequestPermission] != 0 {
		t.Errorf("foreign frames index control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>foo.window.window.Notification.requestPermission()</script>"); got[VerdictRequestPermission] != 0 {
		t.Errorf("foreign window.window control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const {frames:f}=foo;f.foo.Notification.requestPermission()</script>"); got[VerdictRequestPermission] != 0 {
		t.Errorf("foreign destructure frames control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const A=Other,B=A;B.requestPermission()</script>"); got[VerdictRequestPermission] != 0 {
		t.Errorf("multi-decl other control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const Reflect={get:(o,k)=>o[k]};Reflect.get.call(null,window,'Notification').requestPermission()</script>"); got[VerdictRequestPermission] != 0 {
		t.Errorf("shadowed Reflect get.call control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='banana';window[k+'fication'].requestPermission()</script>"); got[VerdictRequestPermission] != 0 {
		t.Errorf("other computed concat control flagged: %v", got)
	}
}
