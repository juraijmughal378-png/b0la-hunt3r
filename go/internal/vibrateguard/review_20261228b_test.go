package vibrateguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: frame qualifiers reach the same
// navigator as window/globalThis/self (parity with
// serviceworker's frame-qualifier rule), so a vibrate call
// through frames/opener/top/parent — direct, indexed,
// chained, aliased or destructured — is the same use and
// must not be missed. A locally bound name of that
// spelling is not the frame and stays quiet.
func TestReview20261228bFrameQualifiers(t *testing.T) {
	mk := func(url, body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: url, ResponseBody: body}
	}
	live := []string{
		`<script>frames.navigator.vibrate(200)</script>`,
		`<script>frames[0].navigator.vibrate(200)</script>`,
		`<script>opener.navigator.vibrate(200)</script>`,
		`<script>top.navigator.vibrate(200)</script>`,
		`<script>parent.navigator.vibrate(200)</script>`,
		`<script>window.top.navigator.vibrate(200)</script>`,
		`<script>top[0][1].navigator.vibrate(200)</script>`,
		`<script>const n=frames[0].navigator;n.vibrate(200)</script>`,
		`<script>const {vibrate}=opener.navigator;vibrate(200)</script>`,
	}
	for _, body := range live {
		got := Analyze([]models.Exchange{mk("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictVibrate || got[0].Loud ||
			got[0].Hits != 1 {
			t.Errorf("frame qualifier missed %q: %+v", body, got)
		}
	}
	// Loud control: a frame-qualified call on plain http
	// is the insecure-context verdict.
	loud := Analyze([]models.Exchange{mk("http://app.example.test/x",
		`<script>frames[0].navigator.vibrate(200)</script>`)})
	if len(loud) != 1 || loud[0].Verdict != VerdictInsecureContext || !loud[0].Loud {
		t.Errorf("loud control: %+v", loud)
	}
	// Positive control: bare spelling still fires.
	got := Analyze([]models.Exchange{mk("https://app.example.test/x",
		`<script>navigator.vibrate(200)</script>`)})
	if len(got) != 1 || got[0].Verdict != VerdictVibrate {
		t.Fatalf("positive control: %+v", got)
	}
	// Lookalikes: a locally bound frame name, a member of
	// another object, and a glued identifier stay quiet.
	quiet := []string{
		`<script>const frames={navigator:{vibrate(){}}};frames.navigator.vibrate(200)</script>`,
		`<script>let opener={navigator:{vibrate(){}}};opener.navigator.vibrate(200)</script>`,
		`<script>top={navigator:{vibrate(){}}};top.navigator.vibrate(200)</script>`,
		`<script>foo.frames[0].navigator.vibrate(200)</script>`,
		`<script>myframes.navigator.vibrate(200)</script>`,
		`<script>foo[0].navigator.vibrate(200)</script>`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{mk("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %+v", body, got)
		}
	}
}
