package broadcastguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28c: an indexed window is a child frame
// (window[0] is frames[0] by spec), so
// window[0].BroadcastChannel is the platform constructor
// exactly as frames[0].BroadcastChannel is. The
// qualifier only accepted the indexed form after the
// literal word "frames", so the window/self/top/parent/
// opener/globalThis indexed spellings (and a nested
// window[0][1] grandchild) were missed entirely.
func TestReview20261228cIndexedFrameQualifier(t *testing.T) {
	for _, body := range []string{
		`<script>new window[0].BroadcastChannel('x')</script>`,
		`<script>new self[0].BroadcastChannel('x')</script>`,
		`<script>new top[0].BroadcastChannel('x')</script>`,
		`<script>new parent[1].BroadcastChannel('x')</script>`,
		`<script>new opener[0].BroadcastChannel('x')</script>`,
		`<script>new globalThis[0].BroadcastChannel('x')</script>`,
		`<script>new window[0][1].BroadcastChannel('x')</script>`,
		`<script>Reflect.construct(window[0].BroadcastChannel,['x'])</script>`,
	} {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictChannel || got[0].Hits != 1 {
			t.Errorf("indexed frame spelling missed: %s -> %+v", body, got)
		}
	}
	// Lookalikes stay inert.
	for _, body := range []string{
		`<script>new foo[0].BroadcastChannel('x')</script>`,
		`<script>new mywindow[0].BroadcastChannel('x')</script>`,
		`<script>new foo.window[0].BroadcastChannel('x')</script>`,
	} {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("lookalike counted: %s -> %+v", body, got)
		}
	}
	// Positive controls: plain and frames[0] still count.
	for _, body := range []string{
		`<script>new BroadcastChannel('x')</script>`,
		`<script>new frames[0].BroadcastChannel('x')</script>`,
	} {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictChannel || got[0].Hits != 1 {
			t.Errorf("positive control broken: %s -> %+v", body, got)
		}
	}
}
