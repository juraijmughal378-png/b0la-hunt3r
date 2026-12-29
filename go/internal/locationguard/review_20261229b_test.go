package locationguard

import "testing"

// 2026-12-29 second pass: alias chains, Reflect.get
// (nested, aliased, alias-keyed), named/indexed frames
// and window proxies, and computed members through a
// literal alias key reach the same API as the plain
// spelling. Reassigned or shadowed aliases, foreign
// frames members, and dynamic keys stay quiet.
func TestReview20261229bLive(t *testing.T) {
	if got := review20261229Verdicts("<script>location.assign('javascript:x')</script>"); got[VerdictScriptScheme] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	if got := review20261229Verdicts("<script>const a=location;const b=a;b.assign('javascript:x')</script>"); got[VerdictScriptScheme] != 1 {
		t.Errorf("alias chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const f=location.assign;const g=f;g.call(location,'javascript:x')</script>"); got[VerdictScriptScheme] != 1 {
		t.Errorf("alias method chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>Reflect.get(window,'location').assign('javascript:x')</script>"); got[VerdictScriptScheme] != 1 {
		t.Errorf("reflect object missed: %v", got)
	}
	if got := review20261229Verdicts("<script>Reflect.get(location,'assign').call(location,'javascript:x')</script>"); got[VerdictScriptScheme] != 1 {
		t.Errorf("reflect method missed: %v", got)
	}
	if got := review20261229Verdicts("<script>Reflect.get(Reflect.get(window,'location'),'assign').call(location,'javascript:x')</script>"); got[VerdictScriptScheme] != 1 {
		t.Errorf("reflect nested missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const R=Reflect;const R2=R;R2.get(window,'location').assign('javascript:x')</script>"); got[VerdictScriptScheme] != 1 {
		t.Errorf("reflect alias chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>frames.foo.location.assign('javascript:x')</script>"); got[VerdictScriptScheme] != 1 {
		t.Errorf("frames named missed: %v", got)
	}
	if got := review20261229Verdicts("<script>frames[0].location.assign('javascript:x')</script>"); got[VerdictScriptScheme] != 1 {
		t.Errorf("frames index missed: %v", got)
	}
	if got := review20261229Verdicts("<script>opener.location.assign('javascript:x')</script>"); got[VerdictScriptScheme] != 1 {
		t.Errorf("opener missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='assign';location[k]('javascript:x')</script>"); got[VerdictScriptScheme] != 1 {
		t.Errorf("computed alias key missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='location';window[k].assign('javascript:x')</script>"); got[VerdictScriptScheme] != 1 {
		t.Errorf("computed object key missed: %v", got)
	}
}
func TestReview20261229bInert(t *testing.T) {
	if got := review20261229Verdicts("<script>const a=location;let b=a;b=foo;b.assign('javascript:x')</script>"); got[VerdictScriptScheme] != 0 {
		t.Errorf("reassigned alias control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>foo.frames.foo.location.assign('javascript:x')</script>"); got[VerdictScriptScheme] != 0 {
		t.Errorf("foreign frames control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const frames={foo:{location:{assign(){}}}};frames.foo.location.assign('javascript:x')</script>"); got[VerdictScriptScheme] != 0 {
		t.Errorf("shadowed frames control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const Reflect={get:(o,k)=>o[k]};Reflect.get(window,'location').assign('javascript:x')</script>"); got[VerdictScriptScheme] != 0 {
		t.Errorf("shadowed Reflect control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>location[next]('javascript:x')</script>"); got[VerdictScriptScheme] != 0 {
		t.Errorf("dynamic key control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='banana';location[k]('javascript:x')</script>"); got[VerdictScriptScheme] != 0 {
		t.Errorf("other key control flagged: %v", got)
	}
}
