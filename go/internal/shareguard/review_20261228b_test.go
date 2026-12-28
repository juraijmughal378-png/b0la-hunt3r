package shareguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: frame qualifiers reach the same
// navigator. frames/opener and indexed frame windows
// (frames[0], window[0], top[0][1]) are Window objects,
// so frames[0].navigator.share is the Web Share API,
// but the qualifier chain only knew
// window/globalThis/self/top/parent in dot form and
// every frame spelling was missed.
func TestReview20261228bFrameQualifiers(t *testing.T) {
	mk := func(rawURL, body string) []Entry {
		return Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: rawURL, ResponseBody: "<script>" + body + "</script>",
		}})
	}
	for _, code := range []string{
		`frames.navigator.share({})`,
		`frames[0].navigator.share({})`,
		`opener.navigator.share({})`,
		`opener?.navigator.share({})`,
		`window[0].navigator.share({})`,
		`window.frames[0].navigator.share({})`,
		`window.top.navigator.share({})`,
		`top[0][1].navigator.share({})`,
		`frames[0].top.navigator.share({})`,
		`parent.frames[1].navigator.share({})`,
		`typeof frames[0].navigator.share === 'function'`,
		`'share' in frames[0].navigator`,
		`Reflect.apply(frames[0].navigator.share, frames[0].navigator, [{}])`,
		`(frames[0].navigator.share)({})`,
	} {
		got := mk("https://app.example.test/x", code)
		if len(got) != 1 || got[0].Verdict != VerdictShare ||
			got[0].Loud || got[0].Hits != 1 {
			t.Errorf("frame qualifier %q: %+v, want one quiet share", code, got)
		}
	}
	got := mk("https://app.example.test/x",
		`frames[0].navigator.canShare({})`)
	if len(got) != 1 || got[0].Verdict != VerdictCanShare || got[0].Loud {
		t.Errorf("frame canShare: %+v, want one quiet canShare", got)
	}
	// Positive controls: plain share stays quiet on
	// https, frame share on http stays loud.
	got = mk("https://app.example.test/x", `navigator.share({})`)
	if len(got) != 1 || got[0].Verdict != VerdictShare || got[0].Loud {
		t.Errorf("quiet control: %+v", got)
	}
	got = mk("http://app.example.test/x",
		`frames[0].navigator.share({})`)
	if len(got) != 1 || got[0].Verdict != VerdictInsecureContext ||
		!got[0].Loud {
		t.Errorf("loud control: %+v", got)
	}
	// A bare navigator shadow does not shadow the frame's
	// navigator.
	got = mk("https://app.example.test/x",
		`let navigator = {}; frames[0].navigator.share({})`)
	if len(got) != 1 || got[0].Verdict != VerdictShare {
		t.Errorf("bare shadow leaked into frame: %+v", got)
	}
	// Lookalikes and shadowed frame bindings stay silent.
	for _, code := range []string{
		`foo.frames[0].navigator.share({})`,
		`foo.opener.navigator.share({})`,
		`myframes.navigator.share({})`,
		`foo[0].navigator.share({})`,
		`let frames = {navigator:{share(){}}}; frames[0].navigator.share({})`,
		`let opener = {navigator:{share(){}}}; opener.navigator.share({})`,
		`function f(frames) { frames.navigator.share({}) }`,
		`const top = {navigator:{share(){}}}; top[0].navigator.share({})`,
	} {
		if got := mk("https://app.example.test/x", code); len(got) != 0 {
			t.Errorf("lookalike %q: %+v, want none", code, got)
		}
	}
}
