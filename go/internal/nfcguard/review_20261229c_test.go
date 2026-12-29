package nfcguard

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
	if got := review20261229Verdicts("<script>new NDEFReader()</script>"); got[VerdictReader] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	if got := review20261229Verdicts("<script>new window.frames[0].NDEFReader()</script>"); got[VerdictReader] != 1 {
		t.Errorf("window frames index missed: %v", got)
	}
	if got := review20261229Verdicts("<script>new window.window.NDEFReader()</script>"); got[VerdictReader] != 1 {
		t.Errorf("window.window missed: %v", got)
	}
	if got := review20261229Verdicts("<script>new globalThis.frames[1].NDEFReader()</script>"); got[VerdictReader] != 1 {
		t.Errorf("globalThis frames index missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const A=NDEFReader,B=A;new B()</script>"); got[VerdictReader] != 1 {
		t.Errorf("multi-decl alias chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const x=1,A=NDEFReader;new A()</script>"); got[VerdictReader] != 1 {
		t.Errorf("comma decl second missed: %v", got)
	}
	if got := review20261229Verdicts("<script>let x,A=NDEFReader;new A()</script>"); got[VerdictReader] != 1 {
		t.Errorf("let comma decl missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {NDEFReader:A}=window;new A()</script>"); got[VerdictReader] != 1 {
		t.Errorf("destructure window missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='NDEFReader';const {[k]:A}=window;new A()</script>"); got[VerdictReader] != 1 {
		t.Errorf("destructure computed key missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {parent:p}=window;new p.NDEFReader()</script>"); got[VerdictReader] != 1 {
		t.Errorf("destructure parent missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {frames:f}=window;new f.foo.NDEFReader()</script>"); got[VerdictReader] != 1 {
		t.Errorf("destructure frames missed: %v", got)
	}
	if got := review20261229Verdicts("<script>let A;A=NDEFReader;new A()</script>"); got[VerdictReader] != 1 {
		t.Errorf("assignment alias missed: %v", got)
	}
	if got := review20261229Verdicts("<script>A=NDEFReader;new A()</script>"); got[VerdictReader] != 1 {
		t.Errorf("bare assignment alias missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const A=((NDEFReader));new A()</script>"); got[VerdictReader] != 1 {
		t.Errorf("double paren alias missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='NDEF';new window[k+'Reader']()</script>"); got[VerdictReader] != 1 {
		t.Errorf("computed concat 1 missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='Reader';new window['NDEF'+k]()</script>"); got[VerdictReader] != 1 {
		t.Errorf("computed concat 2 missed: %v", got)
	}
	if got := review20261229Verdicts("<script>new (Reflect.get.call(null,window,'NDEFReader'))()</script>"); got[VerdictReader] != 1 {
		t.Errorf("reflect form 1 missed: %v", got)
	}
	if got := review20261229Verdicts("<script>new (Reflect.get.apply(null,[window,'NDEFReader']))()</script>"); got[VerdictReader] != 1 {
		t.Errorf("reflect form 2 missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const g=Reflect.get.bind(null);new (g(window,'NDEFReader'))()</script>"); got[VerdictReader] != 1 {
		t.Errorf("reflect form 3 missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {get:g}=Reflect;new (g(window,'NDEFReader'))()</script>"); got[VerdictReader] != 1 {
		t.Errorf("reflect form 4 missed: %v", got)
	}
	if got := review20261229Verdicts("<script>let k;k='NDEFReader';new window[k]()</script>"); got[VerdictReader] != 1 {
		t.Errorf("key assignment alias missed: %v", got)
	}
}
func TestReview20261229cInert(t *testing.T) {
	if got := review20261229Verdicts("<script>let A;A=NDEFReader;A=foo;new A()</script>"); got[VerdictReader] != 0 {
		t.Errorf("reassigned assignment alias control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>new A();A=NDEFReader</script>"); got[VerdictReader] != 0 {
		t.Errorf("use before assignment control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const {NDEFReader:A}=foo;new A()</script>"); got[VerdictReader] != 0 {
		t.Errorf("foreign destructure control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>new foo.window.frames[0].NDEFReader()</script>"); got[VerdictReader] != 0 {
		t.Errorf("foreign frames index control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>new foo.window.window.NDEFReader()</script>"); got[VerdictReader] != 0 {
		t.Errorf("foreign window.window control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const {frames:f}=foo;new f.foo.NDEFReader()</script>"); got[VerdictReader] != 0 {
		t.Errorf("foreign destructure frames control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const A=Other,B=A;new B()</script>"); got[VerdictReader] != 0 {
		t.Errorf("multi-decl other control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const Reflect={get:(o,k)=>o[k]};new (Reflect.get.call(null,window,'NDEFReader'))()</script>"); got[VerdictReader] != 0 {
		t.Errorf("shadowed Reflect get.call control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='banana';new window[k+'Reader']()</script>"); got[VerdictReader] != 0 {
		t.Errorf("other computed concat control flagged: %v", got)
	}
}
