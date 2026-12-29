package idleguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: top, parent, frames, opener and an
// indexed window (window[0] is frames[0]) are window
// objects, so top.IdleDetector is the platform constructor
// exactly as window.IdleDetector is. The qualifier only
// accepted window/globalThis/self, so every
// frame-qualified spelling was missed.
func TestReview20261229FrameQualifiedIdleDetector(t *testing.T) {
	cases := []struct {
		body    string
		verdict string
	}{
		{`<script>new top.IdleDetector()</script>`, VerdictDetector},
		{`<script>new parent.IdleDetector()</script>`, VerdictDetector},
		{`<script>new frames[0].IdleDetector()</script>`, VerdictDetector},
		{`<script>new window[0].IdleDetector()</script>`, VerdictDetector},
		{`<script>opener.IdleDetector.requestPermission()</script>`, VerdictPermission},
		{`<script>new window.top.IdleDetector()</script>`, VerdictDetector},
		{`<script>Reflect.construct(top.IdleDetector,[])</script>`, VerdictDetector},
		{`<script>const D=frames[0].IdleDetector;new D()</script>`, VerdictDetector},
		{`<script>const {IdleDetector:D}=top;new D()</script>`, VerdictDetector},
		{`<script>const IdleDetector=top.IdleDetector;new IdleDetector()</script>`, VerdictDetector},
		{`<script>'IdleDetector' in top</script>`, VerdictDetector},
		{`<script>'IdleDetector' in frames[0]</script>`, VerdictDetector},
		{`<script>typeof opener.IdleDetector</script>`, VerdictDetector},
	}
	for _, c := range cases {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: c.body}})
		if len(got) != 1 || got[0].Verdict != c.verdict || got[0].Hits != 1 {
			t.Errorf("frame-qualified IdleDetector missed: %s -> %+v", c.body, got)
		}
	}
	// Lookalikes and a locally bound frame stay inert.
	for _, body := range []string{
		`<script>new foo.top.IdleDetector()</script>`,
		`<script>new mytop.IdleDetector()</script>`,
		`<script>const opener={IdleDetector:class{}};new opener.IdleDetector()</script>`,
		`<script>const top={IdleDetector:class{}};top.IdleDetector.requestPermission()</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike counted: %s -> %+v", body, got)
		}
	}
	// Positive controls: plain and window spellings still count.
	for _, body := range []string{
		`<script>new IdleDetector()</script>`,
		`<script>new window.IdleDetector()</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictDetector || got[0].Hits != 1 {
			t.Errorf("positive control broken: %s -> %+v", body, got)
		}
	}
}
