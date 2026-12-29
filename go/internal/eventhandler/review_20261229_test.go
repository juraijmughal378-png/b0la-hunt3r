package eventhandler

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 (lane U): frame-qualified sinks,
// abrupt comment closes, parenthesised timer strings and
// legacy octal escapes in a script-scheme target.

func review29Entries(body string) []Entry {
	return Analyze([]models.Exchange{
		page("https://app.example.test/home", body),
	})
}

func TestReview20261229FrameQualifiedSinks(t *testing.T) {
	// top/parent/opener/frames are window proxies, and a
	// qualifier chain (window.top, globalThis.window)
	// still reaches the same sink.
	for _, body := range []string{
		`<button onclick="top.eval(x)">a</button>`,
		`<button onclick="parent.document.write(x)">a</button>`,
		`<button onclick="opener.location=target">a</button>`,
		`<button onclick="window.top.location=target">a</button>`,
		`<button onclick="globalThis.window.eval(x)">a</button>`,
		`<button onclick="window.parent.document.write(x)">a</button>`,
		`<button onclick="frames.setTimeout('go()',0)">a</button>`,
		`<button onclick="top.Function(x)()">a</button>`,
		`<button onclick="window.document.location=target">a</button>`,
	} {
		got := review29Entries(body)
		if len(got) != 1 || got[0].Verdict != VerdictDangerousHandler || !got[0].Loud {
			t.Errorf("missed frame-qualified sink %q: %+v", body, got)
		}
	}
	// Positive controls: a same-named property of an
	// ordinary object is not a frame sink.
	for _, body := range []string{
		`<button onclick="foo.top.location=target">a</button>`,
		`<button onclick="foo.eval(x)">a</button>`,
		`<button onclick="window.foo.eval(x)">a</button>`,
		`<button onclick="save()">a</button>`,
	} {
		got := review29Entries(body)
		if len(got) != 1 || got[0].Verdict != VerdictInlineHandlers || got[0].Loud {
			t.Errorf("benign control not quiet %q: %+v", body, got)
		}
	}
}

func TestReview20261229AbruptCommentClose(t *testing.T) {
	// HTML closes a comment abruptly at <!--> and <!--->,
	// and incorrectly-but-effectively at --!>; markup
	// after those closes is real markup.
	for _, prefix := range []string{"<!-->", "<!--->", "<!-- note --!>"} {
		body := prefix + `<button onclick="eval(x)">a</button>`
		got := review29Entries(body)
		if len(got) != 1 || got[0].Verdict != VerdictDangerousHandler {
			t.Errorf("handler after %q missed: %+v", prefix, got)
		}
	}
	// Positive control: a normally closed comment stays
	// inert, and an unterminated comment swallows the rest.
	for _, body := range []string{
		`<!-- <button onclick="eval(x)"> -->`,
		`<!-- unterminated <button onclick="eval(x)">`,
	} {
		if got := review29Entries(body); len(got) != 0 {
			t.Errorf("inert comment flagged %q: %+v", body, got)
		}
	}
}

func TestReview20261229ParenthesisedTimerAndLocation(t *testing.T) {
	// A parenthesised string is still a string first
	// argument to a timer.
	for _, body := range []string{
		`<button onclick="setTimeout(('go()'),0)">a</button>`,
		"<button onclick=\"setInterval((`go()`),0)\">a</button>",
	} {
		got := review29Entries(body)
		if len(got) != 1 || got[0].Verdict != VerdictDangerousHandler {
			t.Errorf("parenthesised timer string missed %q: %+v", body, got)
		}
	}
	// A parenthesised plain literal is still plain
	// navigation, not a dynamic target.
	for _, body := range []string{
		`<button onclick="location=('/home')">a</button>`,
		`<button onclick="location.assign(('/home'))">a</button>`,
		`<button onclick="setTimeout((save),0)">a</button>`,
	} {
		got := review29Entries(body)
		if len(got) != 1 || got[0].Verdict != VerdictInlineHandlers || got[0].Loud {
			t.Errorf("parenthesised benign control not quiet %q: %+v", body, got)
		}
	}
	// Parenthesised script scheme stays dangerous.
	got := review29Entries(
		`<button onclick="location=('javascript:go()')">a</button>`)
	if len(got) != 1 || got[0].Verdict != VerdictDangerousHandler {
		t.Errorf("parenthesised script scheme missed: %+v", got)
	}
}

func TestReview20261229OctalEscapeScheme(t *testing.T) {
	// Legacy octal escapes decode in a sloppy-mode quoted
	// string: \152 is 'j', \012 is a newline the URL
	// parser strips before the scheme.
	for _, body := range []string{
		`<button onclick="location='\152avascript:go()'">a</button>`,
		`<button onclick="location='\012javascript:go()'">a</button>`,
	} {
		got := review29Entries(body)
		if len(got) != 1 || got[0].Verdict != VerdictDangerousHandler {
			t.Errorf("octal-escaped scheme missed %q: %+v", body, got)
		}
	}
	// Positive control: an octal-escaped plain path is
	// ordinary navigation (\057 is '/').
	got := review29Entries(
		`<button onclick="location='\057home'">a</button>`)
	if len(got) != 1 || got[0].Verdict != VerdictInlineHandlers || got[0].Loud {
		t.Errorf("octal plain path not quiet: %+v", got)
	}
}
