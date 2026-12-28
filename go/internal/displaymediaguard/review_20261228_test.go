package displaymediaguard

import "testing"

// Review 2026-12-28: .call/.apply/immediately-invoked
// .bind on getDisplayMedia really start screen capture
// with the mediaDevices receiver (verified JS semantics),
// but the direct and alias patterns only accepted a bare
// "(" after the method name, so these spellings evaded
// inventory entirely. Sibling guards already count this
// indirection for their APIs.
func TestReview20261228CallApplyBind(t *testing.T) {
	for _, code := range []string{
		"navigator.mediaDevices.getDisplayMedia.call(navigator.mediaDevices, {video:true})",
		"navigator.mediaDevices.getDisplayMedia.apply(navigator.mediaDevices, [{video:true}])",
		"navigator.mediaDevices.getDisplayMedia.bind(navigator.mediaDevices)({video:true})",
		"window.navigator.mediaDevices.getDisplayMedia.call(navigator.mediaDevices, {})",
		"const md = navigator.mediaDevices; md.getDisplayMedia.call(md, {})",
		"const md = navigator.mediaDevices; md.getDisplayMedia.apply(md, [{}])",
		"const md = navigator.mediaDevices; md.getDisplayMedia.bind(md)({})",
	} {
		if got := w25Verdicts("<script>"+code+"</script>", w25HTTPS); got[VerdictCapture] != 1 || len(got) != 1 {
			t.Errorf("indirect capture %q: %v, want one capture", code, got)
		}
	}
	// On plain http the indirect spelling is still loud.
	got := w25Verdicts(
		"<script>navigator.mediaDevices.getDisplayMedia.call(navigator.mediaDevices, {})</script>",
		"http://app.example.test/x")
	if got[VerdictInsecureContext] != 1 || len(got) != 1 {
		t.Errorf("indirect insecure: %v, want one insecure", got)
	}
	// Positive control: the direct call still inventories.
	if got := w25Verdicts("<script>"+w25Call+"</script>", w25HTTPS); got[VerdictCapture] != 1 {
		t.Errorf("positive control direct capture: %v", got)
	}
	// Lookalikes stay inert: a longer indirection name, a
	// bare reference, and an unbound extracted method
	// called bare (illegal invocation in browsers) are
	// not a capture.
	for _, code := range []string{
		"navigator.mediaDevices.getDisplayMedia.call2(navigator.mediaDevices, {})",
		"navigator.mediaDevices.getDisplayMedia.bindx(navigator.mediaDevices)({})",
		"navigator.mediaDevices.getDisplayMedia;",
		"const g = navigator.mediaDevices.getDisplayMedia; g({})",
		"foo.mediaDevices.getDisplayMedia.call(foo.mediaDevices, {})",
	} {
		if got := w25Verdicts("<script>"+code+"</script>", w25HTTPS); len(got) != 0 {
			t.Errorf("lookalike %q: %v, want none", code, got)
		}
	}
}
