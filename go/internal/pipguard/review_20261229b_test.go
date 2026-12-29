package pipguard

import "testing"

// 2026-12-29 second pass: alias chains, Reflect.get
// (nested, aliased, alias-keyed), named/indexed frames
// and window proxies, and computed members through a
// literal alias key reach the same API as the plain
// spelling. Reassigned or shadowed aliases, foreign
// frames members, and dynamic keys stay quiet.
func TestReview20261229bLive(t *testing.T) {
	if got := review20261229Verdicts("<script>v.requestPictureInPicture()</script>"); got[VerdictRequest] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	if got := review20261229Verdicts("<script>const f=v.requestPictureInPicture;const g=f;g.call(v)</script>"); got[VerdictRequest] != 1 {
		t.Errorf("alias method chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>Reflect.get(v,'requestPictureInPicture').call(v)</script>"); got[VerdictRequest] != 1 {
		t.Errorf("reflect method missed: %v", got)
	}
	if got := review20261229Verdicts("<script>Reflect.get(v,'request'+'PictureInPicture').call(v)</script>"); got[VerdictRequest] != 1 {
		t.Errorf("reflect concat missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const R=Reflect;const R2=R;R2.get(v,'requestPictureInPicture').call(v)</script>"); got[VerdictRequest] != 1 {
		t.Errorf("reflect alias chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='requestPictureInPicture';v[k]()</script>"); got[VerdictRequest] != 1 {
		t.Errorf("computed alias key missed: %v", got)
	}
	if got := review20261229Verdicts("<script>frames.foo.document.exitPictureInPicture()</script>"); got[VerdictExit] != 1 {
		t.Errorf("frames exit missed: %v", got)
	}
	if got := review20261229Verdicts("<script>parent.document.exitPictureInPicture()</script>"); got[VerdictExit] != 1 {
		t.Errorf("parent exit missed: %v", got)
	}
	if got := review20261229Verdicts("<script>foo.frames.foo.document.exitPictureInPicture()</script>"); got[VerdictExit] != 0 {
		t.Errorf("foreign frames exit flagged: %v", got)
	}
}
func TestReview20261229bInert(t *testing.T) {
	if got := review20261229Verdicts("<script>const f=v.requestPictureInPicture;let g=f;g=foo;g.call(v)</script>"); got[VerdictRequest] != 0 {
		t.Errorf("reassigned alias control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const Reflect={get:(o,k)=>o[k]};Reflect.get(v,'requestPictureInPicture').call(v)</script>"); got[VerdictRequest] != 0 {
		t.Errorf("shadowed Reflect control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>v[next]()</script>"); got[VerdictRequest] != 0 {
		t.Errorf("dynamic key control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='banana';v[k]()</script>"); got[VerdictRequest] != 0 {
		t.Errorf("other key control flagged: %v", got)
	}
}
