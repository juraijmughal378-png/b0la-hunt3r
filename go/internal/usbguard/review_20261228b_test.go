package usbguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: frame qualifiers reach the same
// navigator.usb as window./top./parent. — frames,
// frames[0], opener, window[0], window.top, top[0][1] —
// but the qualifier chain only knew the plain global
// names, so those calls (and aliases/destructures taken
// through them) were missed.
func TestReview20261228bFrameQualifiers(t *testing.T) {
	mk := func(url, body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: url, ResponseBody: body}
	}
	for _, code := range []string{
		`frames.navigator.usb.requestDevice({})`,
		`frames[0].navigator.usb.requestDevice({})`,
		`opener.navigator.usb.requestDevice({})`,
		`window[0].navigator.usb.requestDevice({})`,
		`window.top.navigator.usb.requestDevice({})`,
		`top[0][1].navigator.usb.requestDevice({})`,
		`parent.frames[1].navigator.usb.requestDevice({})`,
		`const u = frames[0].navigator.usb; u.requestDevice({})`,
		`const {usb} = opener.navigator; usb.requestDevice({})`,
		`Reflect.apply(frames[0].navigator.usb.requestDevice, frames[0].navigator.usb, [{}])`,
	} {
		got := Analyze([]models.Exchange{mk(
			"https://app.example.test/x", "<script>"+code+"</script>")})
		if len(got) != 1 || got[0].Verdict != VerdictRequestDevice ||
			got[0].Loud || got[0].Hits != 1 {
			t.Errorf("frame qualifier %q: %+v, want one quiet requestDevice",
				code, got)
		}
	}
	// Positive controls: plain call stays quiet on https,
	// a frame-qualified call on http stays loud.
	got := Analyze([]models.Exchange{mk(
		"https://app.example.test/x", reviewBody)})
	if len(got) != 1 || got[0].Verdict != VerdictRequestDevice || got[0].Loud {
		t.Fatalf("quiet control: %+v", got)
	}
	got = Analyze([]models.Exchange{mk(
		"http://app.example.test/x",
		`<script>frames[0].navigator.usb.requestDevice({})</script>`)})
	if len(got) != 1 || got[0].Verdict != VerdictInsecureContext || !got[0].Loud {
		t.Errorf("loud control: %+v", got)
	}
	// Lookalikes and shadowed qualifiers stay inert.
	for _, code := range []string{
		`foo.frames[0].navigator.usb.requestDevice({})`,
		`myframes.navigator.usb.requestDevice({})`,
		`foo[0].navigator.usb.requestDevice({})`,
		`foo.opener.navigator.usb.requestDevice({})`,
		`const frames = {navigator:{usb:{requestDevice(){}}}}; frames.navigator.usb.requestDevice({})`,
		`const opener = {navigator:{usb:{requestDevice(){}}}}; opener.navigator.usb.requestDevice({})`,
	} {
		got := Analyze([]models.Exchange{mk(
			"https://app.example.test/x", "<script>"+code+"</script>")})
		if len(got) != 0 {
			t.Errorf("lookalike %q: %+v, want none", code, got)
		}
	}
}
