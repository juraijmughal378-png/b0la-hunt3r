package motionguard

import "testing"

// 2026-12-29 second pass: alias chains, Reflect.get
// (nested, aliased, alias-keyed), named/indexed frames
// and window proxies, and computed members through a
// literal alias key reach the same API as the plain
// spelling. Reassigned or shadowed aliases, foreign
// frames members, and dynamic keys stay quiet.
func TestReview20261229bLive(t *testing.T) {
	if got := review20261229Verdicts("<script>DeviceMotionEvent.requestPermission()</script>"); got[VerdictPermission] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	if got := review20261229Verdicts("<script>const A=DeviceMotionEvent;const B=A;B.requestPermission()</script>"); got[VerdictPermission] != 1 {
		t.Errorf("alias chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>Reflect.get(window,'DeviceMotionEvent').requestPermission()</script>"); got[VerdictPermission] != 1 {
		t.Errorf("reflect missed: %v", got)
	}
	if got := review20261229Verdicts("<script>Reflect.get(DeviceMotionEvent,'requestPermission').call(DeviceMotionEvent)</script>"); got[VerdictPermission] != 1 {
		t.Errorf("reflect method missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const R=Reflect;const R2=R;R2.get(window,'DeviceMotionEvent').requestPermission()</script>"); got[VerdictPermission] != 1 {
		t.Errorf("reflect alias chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>frames.foo.DeviceMotionEvent.requestPermission()</script>"); got[VerdictPermission] != 1 {
		t.Errorf("frames named missed: %v", got)
	}
	if got := review20261229Verdicts("<script>parent.DeviceMotionEvent.requestPermission()</script>"); got[VerdictPermission] != 1 {
		t.Errorf("parent missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='DeviceMotionEvent';window[k].requestPermission()</script>"); got[VerdictPermission] != 1 {
		t.Errorf("computed alias key missed: %v", got)
	}
}
func TestReview20261229bInert(t *testing.T) {
	if got := review20261229Verdicts("<script>const A=DeviceMotionEvent;let B=A;B=Other;B.requestPermission()</script>"); got[VerdictPermission] != 0 {
		t.Errorf("reassigned alias control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>foo.frames.foo.DeviceMotionEvent.requestPermission()</script>"); got[VerdictPermission] != 0 {
		t.Errorf("foreign frames control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const frames={foo:{DeviceMotionEvent:{requestPermission(){}}}};frames.foo.DeviceMotionEvent.requestPermission()</script>"); got[VerdictPermission] != 0 {
		t.Errorf("shadowed frames control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const Reflect={get:(o,k)=>o[k]};Reflect.get(window,'DeviceMotionEvent').requestPermission()</script>"); got[VerdictPermission] != 0 {
		t.Errorf("shadowed Reflect control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>window[next].requestPermission()</script>"); got[VerdictPermission] != 0 {
		t.Errorf("dynamic key control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const A=Other;const B=A;B.requestPermission()</script>"); got[VerdictPermission] != 0 {
		t.Errorf("other alias control flagged: %v", got)
	}
}
