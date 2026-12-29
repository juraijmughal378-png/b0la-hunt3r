package webgpuguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29c: <script:foo> is an unknown element
// (the tag name runs to whitespace, "/" or ">"), so its
// text is not script data. A real nested script and an
// on* handler on the unknown element still run.
func TestReview20261229cTagNameContinuation(t *testing.T) {
	for _, body := range []string{
		`<script:foo>navigator.gpu.requestAdapter()</script:foo>`,
		`<script.foo>navigator.gpu.requestAdapter()</script.foo>`,
	} {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("unknown element flagged %q: %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>navigator.gpu.requestAdapter()</script>`,
		`<script:foo><script>navigator.gpu.requestAdapter()</script></script:foo>`,
		`<script:foo onclick="navigator.gpu.requestAdapter()">x</script:foo>`,
	} {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictRequestAdapter || got[0].Hits != 1 {
			t.Errorf("control %q: got %+v want one request_adapter hit", body, got)
		}
	}
}
