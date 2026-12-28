package audioguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28c: an indexed window is a child frame
// (window[0] is frames[0] by spec) and opener is the
// opening window, so frames[0].AudioContext,
// window[0].AudioContext and opener.AudioContext are the
// platform constructor exactly as top.AudioContext is
// (counted since the first 2026-12-28 pass). The
// qualifier only accepted a bare frame name, so every
// indexed/opener spelling was missed.
func TestReview20261228cIndexedFrameConstructor(t *testing.T) {
	cases := []struct {
		body    string
		verdict string
	}{
		{`<script>new frames[0].AudioContext()</script>`, VerdictContext},
		{`<script>new window[0].AudioContext()</script>`, VerdictContext},
		{`<script>new self[0].OfflineAudioContext(1,44100,44100)</script>`, VerdictOfflineContext},
		{`<script>new top[0][1].AudioContext()</script>`, VerdictContext},
		{`<script>new opener.AudioContext()</script>`, VerdictContext},
		{`<script>new opener[0].AudioContext()</script>`, VerdictContext},
		{`<script>const AC=frames[0].AudioContext;new AC()</script>`, VerdictContext},
		{`<script>const {AudioContext:AC}=window[0];new AC()</script>`, VerdictContext},
		{`<script>Reflect.construct(opener.AudioContext,[])</script>`, VerdictContext},
	}
	for _, c := range cases {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: c.body}})
		if len(got) != 1 || got[0].Verdict != c.verdict || got[0].Hits != 1 {
			t.Errorf("indexed/opener constructor missed: %s -> %+v", c.body, got)
		}
	}
	// Lookalikes and a locally bound opener stay inert.
	for _, body := range []string{
		`<script>new foo[0].AudioContext()</script>`,
		`<script>new mywindow[0].AudioContext()</script>`,
		`<script>new foo.window[0].AudioContext()</script>`,
		`<script>const opener={AudioContext:class{}};new opener.AudioContext()</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike counted: %s -> %+v", body, got)
		}
	}
	// Positive controls: plain and top spellings still count.
	for _, body := range []string{
		`<script>new AudioContext()</script>`,
		`<script>new top.AudioContext()</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictContext || got[0].Hits != 1 {
			t.Errorf("positive control broken: %s -> %+v", body, got)
		}
	}
}
