package audioguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: at the top level (and in a same-origin
// frame) top, parent and frames are the window object, so a
// constructor qualified by one of them is the platform
// constructor exactly as window.AudioContext is. Those
// spellings were missed entirely.
func TestReview20261228FrameQualifiedConstructor(t *testing.T) {
	cases := []struct {
		body    string
		verdict string
	}{
		{`<script>new top.AudioContext()</script>`, VerdictContext},
		{`<script>new parent.OfflineAudioContext(1,44100,44100)</script>`, VerdictOfflineContext},
		{`<script>new frames.AudioContext()</script>`, VerdictContext},
		{`<script>const {AudioContext:AC}=top;new AC()</script>`, VerdictContext},
		{`<script>const AC=parent.AudioContext;new AC()</script>`, VerdictContext},
		{`<script>Reflect.construct(top.AudioContext,[])</script>`, VerdictContext},
	}
	for _, c := range cases {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: c.body}})
		if len(got) != 1 || got[0].Verdict != c.verdict || got[0].Hits != 1 {
			t.Errorf("frame-qualified constructor missed: %s -> %+v", c.body, got)
		}
	}
	// A locally bound top is somebody else's object.
	shadowed := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		Status: 200, URL: "https://app.example.test/x",
		ResponseBody: `<script>const top={AudioContext:class{}};new top.AudioContext()</script>`}})
	if len(shadowed) != 0 {
		t.Errorf("shadowed top flagged: %+v", shadowed)
	}
	// Positive control: the plain and window spellings still count.
	for _, body := range []string{
		`<script>new AudioContext()</script>`,
		`<script>new window.AudioContext()</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictContext {
			t.Errorf("positive control broken: %s -> %+v", body, got)
		}
	}
}
