package keyboardguard

import "testing"

// 2026-12-29 second pass: alias chains, Reflect.get
// (nested, aliased, alias-keyed), named/indexed frames
// and window proxies, and computed members through a
// literal alias key reach the same API as the plain
// spelling. Reassigned or shadowed aliases, foreign
// frames members, and dynamic keys stay quiet.
func TestReview20261229bLive(t *testing.T) {
	if got := review20261229Verdicts("<script>navigator.keyboard.lock()</script>"); got[VerdictLock] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	if got := review20261229Verdicts("<script>const a=navigator;const b=a;b.keyboard.lock()</script>"); got[VerdictLock] != 1 {
		t.Errorf("alias root chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const f=navigator.keyboard.lock;const g=f;g.call(navigator.keyboard)</script>"); got[VerdictLock] != 1 {
		t.Errorf("alias method chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>Reflect.get(Reflect.get(window,'navigator'),'keyboard').lock()</script>"); got[VerdictLock] != 1 {
		t.Errorf("reflect nested missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const R=Reflect;const R2=R;R2.get(navigator,'keyboard').lock()</script>"); got[VerdictLock] != 1 {
		t.Errorf("reflect alias chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>frames.foo.navigator.keyboard.lock()</script>"); got[VerdictLock] != 1 {
		t.Errorf("frames named missed: %v", got)
	}
	if got := review20261229Verdicts("<script>frames[0].navigator.keyboard.lock()</script>"); got[VerdictLock] != 1 {
		t.Errorf("frames index missed: %v", got)
	}
	if got := review20261229Verdicts("<script>window.frames['foo'].navigator.keyboard.lock()</script>"); got[VerdictLock] != 1 {
		t.Errorf("frames bracket missed: %v", got)
	}
	if got := review20261229Verdicts("<script>parent.navigator.keyboard.lock()</script>"); got[VerdictLock] != 1 {
		t.Errorf("parent missed: %v", got)
	}
	if got := review20261229Verdicts("<script>top.navigator.keyboard.lock()</script>"); got[VerdictLock] != 1 {
		t.Errorf("top missed: %v", got)
	}
	if got := review20261229Verdicts("<script>opener.navigator.keyboard.lock()</script>"); got[VerdictLock] != 1 {
		t.Errorf("opener missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='keyboard';navigator[k].lock()</script>"); got[VerdictLock] != 1 {
		t.Errorf("computed alias key missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='key'+'board';const k2=k;navigator[k2].lock()</script>"); got[VerdictLock] != 1 {
		t.Errorf("computed key chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='keyboard';Reflect.get(navigator,k).lock()</script>"); got[VerdictLock] != 1 {
		t.Errorf("reflect alias key missed: %v", got)
	}
}
func TestReview20261229bInert(t *testing.T) {
	if got := review20261229Verdicts("<script>let a=navigator;let b=a;b=foo;b.keyboard.lock()</script>"); got[VerdictLock] != 0 {
		t.Errorf("reassigned root alias control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>b.keyboard.lock();const b=navigator</script>"); got[VerdictLock] != 0 {
		t.Errorf("use before def control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>foo.frames.foo.navigator.keyboard.lock()</script>"); got[VerdictLock] != 0 {
		t.Errorf("foreign frames control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const frames={foo:{navigator:{keyboard:{lock(){}}}}};frames.foo.navigator.keyboard.lock()</script>"); got[VerdictLock] != 0 {
		t.Errorf("shadowed frames control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const Reflect={get:(o,k)=>o[k]};Reflect.get(navigator,'keyboard').lock()</script>"); got[VerdictLock] != 0 {
		t.Errorf("shadowed Reflect control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>navigator[next].lock()</script>"); got[VerdictLock] != 0 {
		t.Errorf("dynamic key control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='banana';navigator[k].lock()</script>"); got[VerdictLock] != 0 {
		t.Errorf("other key control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>let k='keyboard';k='banana';navigator[k].lock()</script>"); got[VerdictLock] != 0 {
		t.Errorf("reassigned key control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const b=foo.navigator;b.keyboard.lock()</script>"); got[VerdictLock] != 0 {
		t.Errorf("foreign root alias control flagged: %v", got)
	}
}
