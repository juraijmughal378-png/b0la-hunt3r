package geolocationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: top, parent, frames, opener and an
// indexed window (window[0] is frames[0]) are window
// objects, so top.navigator.geolocation is the platform
// geolocation exactly as window.navigator.geolocation is.
// The qualifier only accepted window/globalThis/self, so
// every frame-qualified spelling was missed (the other
// guards got this fix on 2026-12-28/28c; this one did not).
func TestReview20261229FrameQualifiedGeolocation(t *testing.T) {
	cases := []struct {
		body    string
		verdict string
	}{
		{`<script>top.navigator.geolocation.getCurrentPosition(f)</script>`, VerdictGetPosition},
		{`<script>parent.navigator.geolocation.watchPosition(f)</script>`, VerdictWatchPosition},
		{`<script>frames[0].navigator.geolocation.getCurrentPosition(f)</script>`, VerdictGetPosition},
		{`<script>window[0].navigator.geolocation.clearWatch(1)</script>`, VerdictClearWatch},
		{`<script>opener.navigator.geolocation.getCurrentPosition(f)</script>`, VerdictGetPosition},
		{`<script>window.top.navigator.geolocation.getCurrentPosition(f)</script>`, VerdictGetPosition},
		{`<script>const g=top.navigator.geolocation;g.getCurrentPosition(f)</script>`, VerdictGetPosition},
		{`<script>const n=frames[0].navigator;n.geolocation.watchPosition(f)</script>`, VerdictWatchPosition},
		{`<script>const {navigator:n}=opener;n.geolocation.getCurrentPosition(f)</script>`, VerdictGetPosition},
		{`<script>'getCurrentPosition' in top.navigator.geolocation</script>`, VerdictGetPosition},
	}
	for _, c := range cases {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: c.body}})
		if len(got) != 1 || got[0].Verdict != c.verdict || got[0].Hits != 1 {
			t.Errorf("frame-qualified geolocation missed: %s -> %+v", c.body, got)
		}
	}
	// Rebinding navigator from a frame still counts (the
	// direct and tracked-alias shapes both see the call,
	// as with window.navigator, so Hits is not pinned).
	got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		Status: 200, URL: "https://app.example.test/x",
		ResponseBody: `<script>const navigator=top.navigator;navigator.geolocation.getCurrentPosition(f)</script>`}})
	if len(got) != 1 || got[0].Verdict != VerdictGetPosition {
		t.Errorf("frame-rebound navigator missed: %+v", got)
	}
	// Lookalikes and a locally bound frame stay inert.
	for _, body := range []string{
		`<script>foo.top.navigator.geolocation.getCurrentPosition(f)</script>`,
		`<script>mytop.navigator.geolocation.getCurrentPosition(f)</script>`,
		`<script>const top={navigator:{geolocation:{getCurrentPosition(){}}}};top.navigator.geolocation.getCurrentPosition(f)</script>`,
		`<script>const opener={navigator:{geolocation:{watchPosition(){}}}};opener.navigator.geolocation.watchPosition(f)</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike counted: %s -> %+v", body, got)
		}
	}
	// Positive controls: plain and window spellings still count.
	for _, body := range []string{
		`<script>navigator.geolocation.getCurrentPosition(f)</script>`,
		`<script>window.navigator.geolocation.getCurrentPosition(f)</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictGetPosition || got[0].Hits != 1 {
			t.Errorf("positive control broken: %s -> %+v", body, got)
		}
	}
}
