package beaconguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28c: an indexed window is a child frame
// (window[0] is frames[0] by spec), so
// frames[0].navigator.sendBeacon(url) queues the same
// beacon as the top.navigator spelling already counted.
// The qualifier check only read the word before the dot,
// which is "]" for an indexed frame, so every indexed
// spelling was missed.
func TestReview20261228cIndexedFrameQualifier(t *testing.T) {
	cases := []struct {
		body    string
		verdict string
	}{
		{`<script>frames[0].navigator.sendBeacon("/collect")</script>`, VerdictSameOrigin},
		{`<script>window[0].navigator.sendBeacon("/collect")</script>`, VerdictSameOrigin},
		{`<script>top[0][1].navigator.sendBeacon("https://tracker.example.test/c")</script>`, VerdictCrossOrigin},
		{`<script>opener[0].navigator.sendBeacon("/collect")</script>`, VerdictSameOrigin},
		{`<script>const n=frames[0].navigator;n.sendBeacon("/collect")</script>`, VerdictSameOrigin},
		{`<script>const {sendBeacon:sb}=window[0].navigator;sb("/collect")</script>`, VerdictSameOrigin},
	}
	for _, c := range cases {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: c.body}})
		if len(got) != 1 || got[0].Verdict != c.verdict || got[0].Hits != 1 {
			t.Errorf("indexed frame beacon missed: %s -> %+v", c.body, got)
		}
	}
	// Lookalikes stay inert: an arbitrary indexed object
	// or a member-qualified frames is not the frame global.
	for _, body := range []string{
		`<script>foo[0].navigator.sendBeacon("/collect")</script>`,
		`<script>mywindow[0].navigator.sendBeacon("/collect")</script>`,
		`<script>foo.frames[0].navigator.sendBeacon("/collect")</script>`,
		`<script>foo.window[0].navigator.sendBeacon("/collect")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike counted: %s -> %+v", body, got)
		}
	}
	// Positive controls: plain and top spellings still count.
	for _, body := range []string{
		`<script>navigator.sendBeacon("/collect")</script>`,
		`<script>top.navigator.sendBeacon("/collect")</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictSameOrigin || got[0].Hits != 1 {
			t.Errorf("positive control broken: %s -> %+v", body, got)
		}
	}
}
