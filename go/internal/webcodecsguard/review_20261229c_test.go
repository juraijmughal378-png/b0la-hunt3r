package webcodecsguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29c: the HTML tokenizer keeps consuming
// a tag name until whitespace, "/" or ">", so
// <script:foo> / <script.foo> are unknown elements whose
// text is not script data. A real nested script and an
// on* handler on the unknown element still run.
func TestReview20261229cTagNameContinuation(t *testing.T) {
	for _, body := range []string{
		`<script:foo>new VideoEncoder({})</script:foo>`,
		`<script.foo>new VideoEncoder({})</script.foo>`,
	} {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("unknown element flagged %q: %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>new VideoEncoder({})</script>`,
		`<script:foo><script>new VideoEncoder({})</script></script:foo>`,
		`<script:foo onclick="new VideoEncoder({})">x</script:foo>`,
	} {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictVideoEncoder || got[0].Hits != 1 {
			t.Errorf("control %q: got %+v want one video_encoder hit", body, got)
		}
	}
}
