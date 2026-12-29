package hidguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: top, parent, frames, opener and an
// indexed window (window[0] is frames[0]) are window
// objects, so top.navigator.hid is the platform WebHID
// exactly as window.navigator.hid is. The qualifier only
// accepted window/globalThis/self, so every
// frame-qualified spelling was missed.
func TestReview20261229FrameQualifiedHID(t *testing.T) {
	cases := []struct {
		body    string
		verdict string
	}{
		{`<script>top.navigator.hid.requestDevice({filters:[]})</script>`, VerdictRequestDevice},
		{`<script>parent.navigator.hid.getDevices()</script>`, VerdictGetDevices},
		{`<script>frames[0].navigator.hid.requestDevice({filters:[]})</script>`, VerdictRequestDevice},
		{`<script>window[0].navigator.hid.getDevices()</script>`, VerdictGetDevices},
		{`<script>opener.navigator.hid.addEventListener('connect',f)</script>`, VerdictDeviceEvent},
		{`<script>window.top.navigator.hid.requestDevice({filters:[]})</script>`, VerdictRequestDevice},
		{`<script>const h=top.navigator.hid;h.requestDevice({filters:[]})</script>`, VerdictRequestDevice},
		{`<script>const n=frames[0].navigator;n.hid.getDevices()</script>`, VerdictGetDevices},
		{`<script>const {navigator:n}=opener;n.hid.requestDevice({filters:[]})</script>`, VerdictRequestDevice},
	}
	for _, c := range cases {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: c.body}})
		if len(got) != 1 || got[0].Verdict != c.verdict || got[0].Hits != 1 {
			t.Errorf("frame-qualified hid missed: %s -> %+v", c.body, got)
		}
	}
	// Rebinding navigator from a frame still counts (the
	// direct and tracked-alias shapes both see the call,
	// as with window.navigator, so Hits is not pinned).
	got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		Status: 200, URL: "https://app.example.test/x",
		ResponseBody: `<script>const navigator=top.navigator;navigator.hid.getDevices()</script>`}})
	if len(got) != 1 || got[0].Verdict != VerdictGetDevices {
		t.Errorf("frame-rebound navigator missed: %+v", got)
	}
	// Lookalikes and a locally bound frame stay inert.
	for _, body := range []string{
		`<script>foo.top.navigator.hid.requestDevice({filters:[]})</script>`,
		`<script>mytop.navigator.hid.requestDevice({filters:[]})</script>`,
		`<script>const top={navigator:{hid:{requestDevice(){}}}};top.navigator.hid.requestDevice({filters:[]})</script>`,
		`<script>const parent={navigator:{hid:{getDevices(){}}}};parent.navigator.hid.getDevices()</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike counted: %s -> %+v", body, got)
		}
	}
	// Positive controls: plain and window spellings still count.
	for _, body := range []string{
		`<script>navigator.hid.requestDevice({filters:[]})</script>`,
		`<script>window.navigator.hid.requestDevice({filters:[]})</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictRequestDevice || got[0].Hits != 1 {
			t.Errorf("positive control broken: %s -> %+v", body, got)
		}
	}
}
