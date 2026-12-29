package midiguard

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
	if got := review20261229Verdicts("<script>navigator.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	if got := review20261229Verdicts("<script>window.frames[0].navigator.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("window frames index missed: %v", got)
	}
	if got := review20261229Verdicts("<script>window.window.navigator.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("window.window missed: %v", got)
	}
	if got := review20261229Verdicts("<script>globalThis.frames[1].navigator.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("globalThis frames index missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const A=navigator,B=A;B.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("multi-decl alias chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const x=1,A=navigator;A.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("comma decl second missed: %v", got)
	}
	if got := review20261229Verdicts("<script>let x,A=navigator;A.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("let comma decl missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {navigator:A}=window;A.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("destructure window missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='navigator';const {[k]:A}=window;A.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("destructure computed key missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {parent:p}=window;p.navigator.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("destructure parent missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {frames:f}=window;f.foo.navigator.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("destructure frames missed: %v", got)
	}
	if got := review20261229Verdicts("<script>let A;A=navigator;A.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("assignment alias missed: %v", got)
	}
	if got := review20261229Verdicts("<script>A=navigator;A.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("bare assignment alias missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const A=((navigator));A.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("double paren alias missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {navigator:{requestMIDIAccess:A}}=window;A.call(navigator)</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("nested destructure missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='request';navigator[k+'MIDIAccess']()</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("computed concat 1 missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='MIDIAccess';navigator['request'+k]()</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("computed concat 2 missed: %v", got)
	}
	if got := review20261229Verdicts("<script>Reflect.get.call(null,navigator,'requestMIDIAccess').call(navigator)</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("reflect form 1 missed: %v", got)
	}
	if got := review20261229Verdicts("<script>Reflect.get.apply(null,[navigator,'requestMIDIAccess']).call(navigator)</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("reflect form 2 missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const g=Reflect.get.bind(null);g(navigator,'requestMIDIAccess').call(navigator)</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("reflect form 3 missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {get:g}=Reflect;g(navigator,'requestMIDIAccess').call(navigator)</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("reflect form 4 missed: %v", got)
	}
	if got := review20261229Verdicts("<script>let k;k='requestMIDIAccess';navigator[k]()</script>"); got[VerdictRequestAccess] != 1 {
		t.Errorf("key assignment alias missed: %v", got)
	}
}
func TestReview20261229cInert(t *testing.T) {
	if got := review20261229Verdicts("<script>let A;A=navigator;A=foo;A.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 0 {
		t.Errorf("reassigned assignment alias control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>A.requestMIDIAccess();A=navigator</script>"); got[VerdictRequestAccess] != 0 {
		t.Errorf("use before assignment control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const {navigator:A}=foo;A.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 0 {
		t.Errorf("foreign destructure control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>foo.window.frames[0].navigator.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 0 {
		t.Errorf("foreign frames index control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>foo.window.window.navigator.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 0 {
		t.Errorf("foreign window.window control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const {frames:f}=foo;f.foo.navigator.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 0 {
		t.Errorf("foreign destructure frames control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const A=Other,B=A;B.requestMIDIAccess()</script>"); got[VerdictRequestAccess] != 0 {
		t.Errorf("multi-decl other control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const Reflect={get:(o,k)=>o[k]};Reflect.get.call(null,navigator,'requestMIDIAccess').call(navigator)</script>"); got[VerdictRequestAccess] != 0 {
		t.Errorf("shadowed Reflect get.call control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='banana';navigator[k+'MIDIAccess']()</script>"); got[VerdictRequestAccess] != 0 {
		t.Errorf("other computed concat control flagged: %v", got)
	}
}
