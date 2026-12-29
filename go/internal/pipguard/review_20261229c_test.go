package pipguard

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
	if got := review20261229Verdicts("<script>document.exitPictureInPicture()</script>"); got[VerdictExit] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	if got := review20261229Verdicts("<script>window.frames[0].document.exitPictureInPicture()</script>"); got[VerdictExit] != 1 {
		t.Errorf("window frames index missed: %v", got)
	}
	if got := review20261229Verdicts("<script>window.window.document.exitPictureInPicture()</script>"); got[VerdictExit] != 1 {
		t.Errorf("window.window missed: %v", got)
	}
	if got := review20261229Verdicts("<script>globalThis.frames[1].document.exitPictureInPicture()</script>"); got[VerdictExit] != 1 {
		t.Errorf("globalThis frames index missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const A=document,B=A;B.exitPictureInPicture()</script>"); got[VerdictExit] != 1 {
		t.Errorf("multi-decl alias chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const x=1,A=document;A.exitPictureInPicture()</script>"); got[VerdictExit] != 1 {
		t.Errorf("comma decl second missed: %v", got)
	}
	if got := review20261229Verdicts("<script>let x,A=document;A.exitPictureInPicture()</script>"); got[VerdictExit] != 1 {
		t.Errorf("let comma decl missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {document:A}=window;A.exitPictureInPicture()</script>"); got[VerdictExit] != 1 {
		t.Errorf("destructure window missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='document';const {[k]:A}=window;A.exitPictureInPicture()</script>"); got[VerdictExit] != 1 {
		t.Errorf("destructure computed key missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {parent:p}=window;p.document.exitPictureInPicture()</script>"); got[VerdictExit] != 1 {
		t.Errorf("destructure parent missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {frames:f}=window;f.foo.document.exitPictureInPicture()</script>"); got[VerdictExit] != 1 {
		t.Errorf("destructure frames missed: %v", got)
	}
	if got := review20261229Verdicts("<script>let A;A=document;A.exitPictureInPicture()</script>"); got[VerdictExit] != 1 {
		t.Errorf("assignment alias missed: %v", got)
	}
	if got := review20261229Verdicts("<script>A=document;A.exitPictureInPicture()</script>"); got[VerdictExit] != 1 {
		t.Errorf("bare assignment alias missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const A=((document));A.exitPictureInPicture()</script>"); got[VerdictExit] != 1 {
		t.Errorf("double paren alias missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {document:{exitPictureInPicture:A}}=window;A.call(document)</script>"); got[VerdictExit] != 1 {
		t.Errorf("nested destructure missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='request';v[k+'PictureInPicture']()</script>"); got[VerdictRequest] != 1 {
		t.Errorf("extra live missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='PictureInPicture';v['request'+k]()</script>"); got[VerdictRequest] != 1 {
		t.Errorf("extra live missed: %v", got)
	}
	if got := review20261229Verdicts("<script>Reflect.get.call(null,v,'requestPictureInPicture').call(v)</script>"); got[VerdictRequest] != 1 {
		t.Errorf("extra live missed: %v", got)
	}
	if got := review20261229Verdicts("<script>Reflect.get.apply(null,[v,'requestPictureInPicture']).call(v)</script>"); got[VerdictRequest] != 1 {
		t.Errorf("extra live missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const g=Reflect.get.bind(null);g(v,'requestPictureInPicture').call(v)</script>"); got[VerdictRequest] != 1 {
		t.Errorf("extra live missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const {get:g}=Reflect;g(v,'requestPictureInPicture').call(v)</script>"); got[VerdictRequest] != 1 {
		t.Errorf("extra live missed: %v", got)
	}
	if got := review20261229Verdicts("<script>let k;k='requestPictureInPicture';v[k]()</script>"); got[VerdictRequest] != 1 {
		t.Errorf("extra live missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const f=v.requestPictureInPicture,g=f;g.call(v)</script>"); got[VerdictRequest] != 1 {
		t.Errorf("extra live missed: %v", got)
	}
	if got := review20261229Verdicts("<script>let f;f=v.requestPictureInPicture;f.call(v)</script>"); got[VerdictRequest] != 1 {
		t.Errorf("extra live missed: %v", got)
	}
}
func TestReview20261229cInert(t *testing.T) {
	if got := review20261229Verdicts("<script>let A;A=document;A=foo;A.exitPictureInPicture()</script>"); got[VerdictExit] != 0 {
		t.Errorf("reassigned assignment alias control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>A.exitPictureInPicture();A=document</script>"); got[VerdictExit] != 0 {
		t.Errorf("use before assignment control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const {document:A}=foo;A.exitPictureInPicture()</script>"); got[VerdictExit] != 0 {
		t.Errorf("foreign destructure control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>foo.window.frames[0].document.exitPictureInPicture()</script>"); got[VerdictExit] != 0 {
		t.Errorf("foreign frames index control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>foo.window.window.document.exitPictureInPicture()</script>"); got[VerdictExit] != 0 {
		t.Errorf("foreign window.window control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const {frames:f}=foo;f.foo.document.exitPictureInPicture()</script>"); got[VerdictExit] != 0 {
		t.Errorf("foreign destructure frames control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const A=Other,B=A;B.exitPictureInPicture()</script>"); got[VerdictExit] != 0 {
		t.Errorf("multi-decl other control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='banana';v[k+'PictureInPicture']()</script>"); got[VerdictRequest] != 0 {
		t.Errorf("extra inert control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const Reflect={get:(o,k)=>o[k]};Reflect.get.call(null,v,'requestPictureInPicture').call(v)</script>"); got[VerdictRequest] != 0 {
		t.Errorf("extra inert control flagged: %v", got)
	}
}
