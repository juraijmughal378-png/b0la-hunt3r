package beaconguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: navigator.sendBeacon.bind(navigator)(url)
// executes sendBeacon exactly as the .call/.apply spellings
// do (and a URL pre-bound as bind's second argument is the
// URL it queues), but the bind-call spelling was missed.
func TestReview20261228BindCall(t *testing.T) {
	cases := []struct {
		body    string
		verdict string
	}{
		{`<script>navigator.sendBeacon.bind(navigator)("/collect")</script>`, VerdictSameOrigin},
		{`<script>navigator.sendBeacon.bind(navigator,"https://tracker.example.test/c")()</script>`, VerdictCrossOrigin},
		{`<script>const n=navigator;n.sendBeacon.bind(n)("/collect")</script>`, VerdictSameOrigin},
		{`<script>const sb=navigator.sendBeacon;sb.bind(navigator)("/collect")</script>`, VerdictSameOrigin},
	}
	for _, c := range cases {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: c.body}})
		if len(got) != 1 || got[0].Verdict != c.verdict || got[0].Hits != 1 {
			t.Errorf("bind-call beacon missed: %s -> %+v", c.body, got)
		}
	}
	// A bind that is never called queues nothing.
	never := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		Status: 200, URL: "https://app.example.test/x",
		ResponseBody: `<script>navigator.sendBeacon.bind(navigator)</script>`}})
	if len(never) != 0 {
		t.Errorf("never-called bind flagged: %+v", never)
	}
	// Positive control: the plain spelling still counts.
	got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		Status: 200, URL: "https://app.example.test/x",
		ResponseBody: `<script>navigator.sendBeacon("/collect")</script>`}})
	if len(got) != 1 || got[0].Verdict != VerdictSameOrigin {
		t.Errorf("positive control broken: %+v", got)
	}
}
