package mediarecorderguard

import "testing"

// 2026-12-29 second pass: alias chains, Reflect.get
// (nested, aliased, alias-keyed), named/indexed frames
// and window proxies, and computed members through a
// literal alias key reach the same API as the plain
// spelling. Reassigned or shadowed aliases, foreign
// frames members, and dynamic keys stay quiet.
func TestReview20261229bLive(t *testing.T) {
	if got := review20261229Verdicts("<script>new MediaRecorder(s)</script>"); got[VerdictRecorder] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	if got := review20261229Verdicts("<script>const A=MediaRecorder;const B=A;new B(s)</script>"); got[VerdictRecorder] != 1 {
		t.Errorf("alias chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const w=window;const w2=w;new w2.MediaRecorder(s)</script>"); got[VerdictRecorder] != 1 {
		t.Errorf("alias window chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const R=Reflect;const R2=R;new (R2.get(window,'MediaRecorder'))(s)</script>"); got[VerdictRecorder] != 1 {
		t.Errorf("reflect alias chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>new frames.foo.MediaRecorder(s)</script>"); got[VerdictRecorder] != 1 {
		t.Errorf("frames named missed: %v", got)
	}
	if got := review20261229Verdicts("<script>new frames[0].MediaRecorder(s)</script>"); got[VerdictRecorder] != 1 {
		t.Errorf("frames index missed: %v", got)
	}
	if got := review20261229Verdicts("<script>new parent.MediaRecorder(s)</script>"); got[VerdictRecorder] != 1 {
		t.Errorf("parent missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='MediaRecorder';new window[k](s)</script>"); got[VerdictRecorder] != 1 {
		t.Errorf("computed alias key missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='Media'+'Recorder';const k2=k;new window[k2](s)</script>"); got[VerdictRecorder] != 1 {
		t.Errorf("computed key chain missed: %v", got)
	}
}
func TestReview20261229bInert(t *testing.T) {
	if got := review20261229Verdicts("<script>const A=MediaRecorder;let B=A;B=Other;new B(s)</script>"); got[VerdictRecorder] != 0 {
		t.Errorf("reassigned alias control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>new foo.frames.foo.MediaRecorder(s)</script>"); got[VerdictRecorder] != 0 {
		t.Errorf("foreign frames control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const frames={foo:{MediaRecorder:class{}}};new frames.foo.MediaRecorder(s)</script>"); got[VerdictRecorder] != 0 {
		t.Errorf("shadowed frames control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const Reflect={get:(o,k)=>o[k]};new (Reflect.get(window,'MediaRecorder'))(s)</script>"); got[VerdictRecorder] != 0 {
		t.Errorf("shadowed Reflect control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>new window[next](s)</script>"); got[VerdictRecorder] != 0 {
		t.Errorf("dynamic key control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const A=Other;const B=A;new B(s)</script>"); got[VerdictRecorder] != 0 {
		t.Errorf("other alias control flagged: %v", got)
	}
}
