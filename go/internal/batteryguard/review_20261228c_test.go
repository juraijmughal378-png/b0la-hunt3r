package batteryguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28c: top/parent/frames/opener (and an
// indexed frame, window[0] being frames[0]) reach the
// same navigator on a same-origin frame, so
// top.navigator.getBattery() is the Battery Status shape
// exactly as window.navigator.getBattery() is. The
// qualifier only accepted window/globalThis/self, so
// every frame spelling was missed (sibling guards
// already accept these qualifiers).
func TestReview20261228cFrameQualifiers(t *testing.T) {
	for _, body := range []string{
		`<script>top.navigator.getBattery()</script>`,
		`<script>parent.navigator.getBattery()</script>`,
		`<script>frames.navigator.getBattery()</script>`,
		`<script>frames[0].navigator.getBattery()</script>`,
		`<script>opener.navigator.getBattery()</script>`,
		`<script>window[0].navigator.getBattery()</script>`,
		`<script>window.top.navigator.getBattery()</script>`,
		`<script>top[0][1].navigator.getBattery()</script>`,
		`<script>const nav=top.navigator;nav.getBattery()</script>`,
		`<script>const gb=frames[0].navigator.getBattery;gb.call(frames[0].navigator)</script>`,
		`<script>'getBattery' in top.navigator</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictGetBattery || got[0].Hits != 1 {
			t.Errorf("frame-qualified getBattery missed: %s -> %+v", body, got)
		}
	}
	// A frame-qualified BatteryManager is the platform
	// interface too.
	got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		Status: 200, URL: "https://app.example.test/x",
		ResponseBody: `<script>typeof top.BatteryManager</script>`}})
	if len(got) != 1 || got[0].Verdict != VerdictManager {
		t.Errorf("frame-qualified BatteryManager missed: %+v", got)
	}
	// Lookalikes stay inert.
	for _, body := range []string{
		`<script>foo.top.navigator.getBattery()</script>`,
		`<script>mytop.navigator.getBattery()</script>`,
		`<script>foo.frames[0].navigator.getBattery()</script>`,
		`<script>foo[0].navigator.getBattery()</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike counted: %s -> %+v", body, got)
		}
	}
	// Positive control: the plain spelling still counts.
	got = Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		Status: 200, URL: "https://app.example.test/x",
		ResponseBody: `<script>navigator.getBattery()</script>`}})
	if len(got) != 1 || got[0].Verdict != VerdictGetBattery || got[0].Hits != 1 {
		t.Errorf("positive control broken: %+v", got)
	}
}
