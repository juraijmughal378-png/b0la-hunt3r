package motionguard

import "testing"

// Lane AW wave7 (2026-12-30): alias event name, eval
// alias, spread listener and defineProperty handler
// residuals — spellings a browser runs identically to
// the direct shapes.
func TestLaneAW7MotionResiduals(t *testing.T) {
	// Positive control: direct spelling.
	if got := review20261229Verdicts("<script>addEventListener('devicemotion',f)</script>"); got[VerdictMotionEvent] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	live := []struct{ js, verdict string }{
		{"const e='devicemotion';addEventListener(e,f)", VerdictMotionEvent},
		{"const e='device'+'orientation';window.addEventListener(e,f)", VerdictOrientationEvent},
		{"const a='devicemotion',b=a;addEventListener(b,f)", VerdictMotionEvent},
		{"const e=eval;e('DeviceMotionEvent.requestPermission()')", VerdictPermission},
		{"const e=window.eval;e('DeviceMotionEvent.requestPermission()')", VerdictPermission},
		{"const e=eval,f2=e;f2('DeviceMotionEvent.requestPermission()')", VerdictPermission},
		{"const a=['devicemotion',f];addEventListener(...a)", VerdictMotionEvent},
		{"Object.defineProperty(window,'ondevicemotion',{value:f})", VerdictMotionEvent},
		{"Reflect.defineProperty(globalThis,'ondeviceorientation',{value:f})", VerdictOrientationEvent},
		{"Object.defineProperty(window,'on'+'devicemotion',{value:f})", VerdictMotionEvent},
		{"Object.defineProperties(window,{ondevicemotion:{value:f}})", VerdictMotionEvent},
	}
	for _, tc := range live {
		if got := review20261229Verdicts("<script>" + tc.js + "</script>"); got[tc.verdict] != 1 {
			t.Errorf("%s: verdict %s not in %v", tc.js, tc.verdict, got)
		}
	}
	inert := []string{
		"let e='devicemotion';e='click';addEventListener(e,f)",
		"const e='click';addEventListener(e,f)",
		"addEventListener(e,f);const e='devicemotion'",
		"let e=eval;e=foo;e('DeviceMotionEvent.requestPermission()')",
		"const e=foo.eval;e('DeviceMotionEvent.requestPermission()')",
		"const a=['click',f];addEventListener(...a)",
		"Object.defineProperty(foo,'ondevicemotion',{value:f})",
		"Object.defineProperty(window,'onclick',{value:f})",
		"Object.defineProperty(window,'ondevicemotion',{value:null})",
		"const Object={defineProperty:function(){}};Object.defineProperty(window,'ondevicemotion',{value:f})",
	}
	for _, js := range inert {
		if got := review20261229Verdicts("<script>" + js + "</script>"); len(got) != 0 {
			t.Errorf("%s: inert shape flagged: %v", js, got)
		}
	}
}
