package vibrateguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: a locally bound window/globalThis/self
// is not the global object, so a vibrate call qualified by
// it (direct, alias, or destructured) is a lookalike and
// must stay quiet — the same rule usbguard already applies
// to shadowed qualifiers.
func TestReview20261228ShadowedQualifierQuiet(t *testing.T) {
	mk := func(url, body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: url, ResponseBody: body}
	}
	quiet := []string{
		`<script>const window={navigator:{vibrate(){}}};window.navigator.vibrate(200)</script>`,
		`<script>let self={navigator:{vibrate(){}}};self.navigator.vibrate(200)</script>`,
		`<script>window={navigator:{vibrate(){}}};window.navigator.vibrate(200)</script>`,
		`<script>const globalThis={navigator:{vibrate(){}}};const n=globalThis.navigator;n.vibrate(200)</script>`,
		`<script>const window={navigator:{vibrate(){}}};const {vibrate}=window.navigator;vibrate(200)</script>`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{mk("https://app.example.test/x", body)}); len(got) != 0 {
			t.Fatalf("shadowed qualifier flagged %q: %+v", body, got)
		}
	}
	// Positive controls: unshadowed qualified and bare
	// spellings still fire quiet on https and loud on http;
	// shadowing one name does not mute the others, and an
	// IIFE window parameter (the passed global) stays live.
	live := []string{
		`<script>window.navigator.vibrate(200)</script>`,
		`<script>const window={navigator:{vibrate(){}}};navigator.vibrate(200)</script>`,
		`<script>const navigator={vibrate(){}};window.navigator.vibrate(200)</script>`,
		`<script>const navigator={vibrate(){}};const n=window.navigator;n.vibrate(200)</script>`,
		`<script>(function(window){window.navigator.vibrate(200)})(window)</script>`,
	}
	for _, body := range live {
		got := Analyze([]models.Exchange{mk("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictVibrate || got[0].Loud {
			t.Fatalf("live spelling missed %q: %+v", body, got)
		}
	}
	loud := Analyze([]models.Exchange{mk("http://app.example.test/x", reviewBody)})
	if len(loud) != 1 || loud[0].Verdict != VerdictInsecureContext || !loud[0].Loud {
		t.Fatalf("loud control: %+v", loud)
	}
}
